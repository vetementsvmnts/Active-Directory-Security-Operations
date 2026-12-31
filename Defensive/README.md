# Defensive Security Operations

**Domain:** Active Directory & Enterprise Identity Infrastructure  
**Classification:** Public Portfolio / Sanitized Technical Documentation  
**Parent Repository:** [Active-Directory-Security-Operations](../README.md)

---

## Purpose

This directory defines the defensive counterpart to the offensive assessments in [`../Offensive/`](../Offensive/). It contains detection engineering rules, hardening baselines, monitoring guidance, and control mappings designed to prevent, detect, and contain Active Directory compromise paths across identity, file services, and endpoint execution layers.

---

## Defensive Engineering Pillars

1. **Identity & Kerberos Security**
   - Audit and eliminate accounts with `Do not require Kerberos pre-authentication` (`UF_DONT_REQUIRE_PREAUTH`)
   - Enforce AES encryption for Kerberos; restrict or monitor RC4-HMAC (`0x17`) service tickets
   - Migrate service accounts with SPNs to Group Managed Service Accounts (gMSAs) with 25+ character passwords

2. **Privileged Access & Tiering**
   - Enforce Microsoft Tiered Administration Model (Tier 0 / Tier 1 / Tier 2)
   - Remove `SeBackupPrivilege` and `SeRestorePrivilege` from non-Tier-0 accounts
   - Deploy Windows LAPS for local Administrator password rotation
   - Restrict WinRM, WMI, and RDP to Privileged Access Workstations (PAWs) / jump hosts

3. **File & Network Services Hardening**
   - Disable anonymous SMB / SAMR null sessions (`RestrictAnonymous=2`, `RestrictNullSessAccess=1`)
   - Apply `root_squash` and host-based allowlists to NFS exports; remove `everyone` permissions
   - Remove domain database backups (`ntds.dit`, `SYSTEM` hives, `.zip` archives) from SMB shares
   - Audit and sanitize user home folders for PowerShell CLIXML credential files, cookies, and backup scripts

4. **Credential Protection & Endpoint Controls**
   - Enable Windows Defender Credential Guard and Remote Credential Guard
   - Enforce SMB signing and LDAP signing/channel binding
   - Disable NTLM where feasible; monitor Pass-the-Hash indicators (Type 3 / Type 10 NTLM logons)
   - Block or audit `diskshadow.exe`, `ntdsutil.exe`, `vssadmin.exe`, and `robocopy /b`

5. **Audit Policy & Telemetry Coverage**
   - Enable Advanced Audit Policy: Directory Service Access, Account Management, Logon/Logoff, Detailed File Share, Process Creation (4688 with command line)
   - Apply SACLs to `C:\Windows\NTDS\ntds.dit` and `C:\Windows\System32\config\SYSTEM`
   - Deploy Sysmon / EDR for process lineage, named pipes, and credential dumping detection
   - Forward Windows Security logs and WinRM operational logs to SIEM


