#include <dlfcn.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <unistd.h>
#include <cstring>
#include <cstdio>
#include <netdb.h>
#include <map>
#include <string>
#include <fstream>
#include <fcntl.h>
#include <errno.h>

const char* CONFIG_FILE = "/etc/biboumi/whitelist_tunnels.conf";
const char* SOCKS5_IP = "127.0.0.1";
const int SOCKS5_PORT = 4447;

std::map<std::string, std::string> dns_map;     // domain -> fake_ip
std::map<std::string, std::string> reverse_map; // fake_ip -> domain
bool initialized = false;

typedef int (*getaddrinfo_t)(const char*, const char*, const struct addrinfo*, struct addrinfo**);
typedef int (*connect_t)(int, const struct sockaddr*, socklen_t);

void load_config() {
    std::ifstream file(CONFIG_FILE);
    if (!file.is_open()) {
        fprintf(stderr, "[Hook] CRITICAL: Could not open %s\n", CONFIG_FILE);
        initialized = true;
        return;
    }
    
    printf("\n[Hook] --- INITIALIZING WHITELISTED SERVERS ---\n");
    std::string domain, fake_ip;
    int port;
    while (file >> domain >> fake_ip >> port) {
        if (domain[0] == '#') continue; 
        dns_map[domain] = fake_ip;
        reverse_map[fake_ip] = domain;
        // Display whitelisted servers
        printf("[Whitelist] %-25s -> %-15s (Port: %d)\n", domain.c_str(), fake_ip.c_str(), port);
    }
    printf("[Hook] ---------------------------------------------\n\n");
    initialized = true;
}

bool socks5_handshake_domain(int sockfd, const char* domain, int port) {
    unsigned char buf[512];
    
    buf[0] = 0x05; buf[1] = 0x01; buf[2] = 0x00;
    if (send(sockfd, buf, 3, 0) != 3) return false;
    if (recv(sockfd, buf, 2, 0) != 2 || buf[0] != 0x05 || buf[1] != 0x00) return false;

    size_t domain_len = strlen(domain);
    buf[0] = 0x05; buf[1] = 0x01; buf[2] = 0x00; buf[3] = 0x03;
    buf[4] = (unsigned char)domain_len;
    memcpy(&buf[5], domain, domain_len);
    unsigned short p = htons(port);
    memcpy(&buf[5 + domain_len], &p, 2);

    if (send(sockfd, buf, 7 + domain_len, 0) != (ssize_t)(7 + domain_len)) return false;
    
    if (recv(sockfd, buf, 10, 0) < 4 || buf[1] != 0x00) return false;

    return true;
}

extern "C" int getaddrinfo(const char *node, const char *service, const struct addrinfo *hints, struct addrinfo **res) {
    static getaddrinfo_t real_getaddrinfo = (getaddrinfo_t)dlsym(RTLD_NEXT, "getaddrinfo");
    if (!initialized) load_config();
    if (node != NULL) {
        std::string host(node);
        if (host == "127.0.0.1" || host == "localhost") return real_getaddrinfo(node, service, hints, res);
        if (dns_map.count(host)) return real_getaddrinfo(dns_map[host].c_str(), service, hints, res);
        return EAI_NONAME;
    }
    return real_getaddrinfo(node, service, hints, res);
}

extern "C" int connect(int sockfd, const struct sockaddr* addr, socklen_t addrlen) {
    static connect_t real_connect = (connect_t)dlsym(RTLD_NEXT, "connect");
    if (!initialized) load_config();

    if (addr != NULL && addr->sa_family == AF_INET) {
        struct sockaddr_in* ad = (struct sockaddr_in*)addr;
        int target_port = ntohs(ad->sin_port);
        char ip_str[INET_ADDRSTRLEN];
        inet_ntop(AF_INET, &(ad->sin_addr), ip_str, INET_ADDRSTRLEN);

        if (strcmp(ip_str, "127.0.0.1") == 0) return real_connect(sockfd, addr, addrlen);

        if (target_port == 6667 && reverse_map.count(ip_str)) {
            std::string original_domain = reverse_map[ip_str];

            // Connection Logging
            printf("[Hook] CONNECT: %s (%s) Port %d -> Routing via SOCKS5 (127.0.0.1:4447)\n", 
                   original_domain.c_str(), ip_str, target_port);

            int flags = fcntl(sockfd, F_GETFL, 0);
            fcntl(sockfd, F_SETFL, flags & ~O_NONBLOCK);

            struct sockaddr_in proxy_addr;
            memset(&proxy_addr, 0, sizeof(proxy_addr));
            proxy_addr.sin_family = AF_INET;
            proxy_addr.sin_port = htons(SOCKS5_PORT);
            proxy_addr.sin_addr.s_addr = inet_addr(SOCKS5_IP);

            int res = real_connect(sockfd, (struct sockaddr*)&proxy_addr, sizeof(proxy_addr));
            if (res == 0) {
                if (!socks5_handshake_domain(sockfd, original_domain.c_str(), 6667)) {
                    fprintf(stderr, "[Hook] SOCKS5 Handshake FAILED for %s\n", original_domain.c_str());
                    errno = ECONNREFUSED;
                    res = -1;
                } else {
                    // Success Logging
                    printf("[Hook] SUCCESS: Handshake established for %s\n", original_domain.c_str());
                }
            } else {
                fprintf(stderr, "[Hook] Proxy unreachable for %s (errno: %d)\n", original_domain.c_str(), errno);
            }

            fcntl(sockfd, F_SETFL, flags);
            return res;
        }

        // Kill-switch logging
        printf("[Hook] BLOCKED: unauthorized connection attempt to %s:%d\n", ip_str, target_port);
        return -1; 
    }
    return real_connect(sockfd, addr, addrlen);
}