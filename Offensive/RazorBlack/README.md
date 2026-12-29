# Active Directory Security Assessment — RazorBlack (HAVEN-DC)

**Domain:** `raz0rblack.thm`  
**Domain Controller:** `HAVEN-DC` (`DC=raz0rblack,DC=thm`)  
**Objective:** Assess Active Directory attack surface, validate credential exposure, and demonstrate domain compromise path.  
**Classification:** Public Portfolio / Sanitized Technical Report

---

## Executive Summary

The assessment identified multiple compounding misconfigurations across identity, file-sharing, and privilege controls that allowed full Domain Controller compromise from an unauthenticated starting position:

1. Anonymous/Everyone NFS export exposing employee data.
2. Kerberos account without pre-authentication (`AS-REP Roasting`).
3. Password reuse and expired-account handling abuse (`SAMR`).
4. Sensitive backup archive (`ntds.dit` + `SYSTEM`) stored on an SMB share.
5. Kerberoastable service account with weak password.
6. Excessive privilege (`SeBackupPrivilege`) and WinRM access.
7. Pass-the-Hash (PtH) authentication using extracted NTLM hashes.

---

## 1. Reconnaissance & Enumeration

| Service | Port | Finding |
|---|---|---|
| LDAP | 389 | RootDSE exposed; domain naming context `DC=raz0rblack,DC=thm` |
| NFS | 2049 | Export `/users` accessible by `everyone` |
| Kerberos | 88 | KDC available for username enumeration/roasting |
| SMB | 445 | Signing enabled; shares include `trash` |
| WinRM | 5985 | HTTP WinRM enabled |

### Key commands

```bash
# LDAP RootDSE -> Domain Name
ldapsearch -x -H ldap://<DC_IP> -s base namingContexts

# NFS enumeration
showmount -e <DC_IP>
sudo mkdir -p /mnt/users
sudo mount -t nfs <DC_IP>:/users /mnt/users -o nolock
sudo ls -la /mnt/users
