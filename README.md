# File Integrity Monitor (FIM)

A lightweight, dependency-free **File Integrity Monitor** for Linux, written in pure Python 3 (standard library only). It detects unauthorised changes to a directory tree by comparing SHA-256 digests against a trusted baseline, in real time, with colour-coded terminal alerts and a persistent audit log.

Built as a practical demonstration of host-based intrusion detection: the same principle behind tools such as Tripwire, AIDE and OSSEC.

---

## Overview

Attackers who compromise a Linux host almost always touch the filesystem: they append a backdoor to `~/.bashrc`, drop a reverse shell in `/tmp` or `/var/www`, alter `sshd_config`, or delete logs to cover their tracks. A FIM gives you a cryptographic tripwire for exactly those actions.

