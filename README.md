## General
This is an I2P transport hook for the **Biboumi IRC Gateway**. It uses LD_PRELOAD to intercept network calls.

Modifying software is a pain. It takes time and effort and is not always feasible.
This code is a straightforward hook that provides i2p integration, whitelisting and no clearnet leaking.
Currently it works with i2p SOCKS proxy.

## Prerequisites

Make sure to read general Beboumi installation with ejabberd. It is simple.

DO NOT install beboumi from repos. Build it from source!
  ```bash
  cmake .
  make
  ```


## Building

  ```bash
  g++ -fPIC -shared -o biboumi_i2p_hook.so biboumi_i2p_hook.cpp -ldl
  ```

Create user/group beboumi
  ```bash
  sudo useradd -r -g biboumi -s /usr/sbin/nologin -d /var/lib/biboumi -m biboumi
  ```
Set permissions
  ```bash
  sudo chown biboumi:biboumi /etc/biboumi/biboumi.cfg
  sudo chmod 600 /etc/biboumi/biboumi.cfg
  sudo chown -R biboumi:biboumi /var/lib/biboumi
  ```
Ensure the directory and file are owned by biboumi

  ```bash
  sudo chown biboumi:biboumi /etc/biboumi/whitelist_tunnels.conf
  sudo chmod 644 /etc/biboumi/whitelist_tunnels.conf
  ```

## Running

  ```bash
  sudo -u biboumi LD_PRELOAD={$PATH_to_beboumi-i2p}/biboumi_i2p_hook.so {$PATH_to_beboumi}/biboumi /etc/biboumi/biboumi.cfg
  ```


