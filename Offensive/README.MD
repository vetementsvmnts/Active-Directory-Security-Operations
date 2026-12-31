# Offensive Security Operations

**Domain:** Active Directory & Enterprise Identity Infrastructure  
**Classification:** Public Portfolio / Sanitized Technical Documentation  
**Parent Repository:** [Active-Directory-Security-Operations](../README.md)

---

## Purpose

This directory contains offensive security assessments, adversary emulation methodologies, and sanitized technical validation records for Active Directory environments. The objective is to identify exploitable misconfigurations, validate attack paths, and produce actionable evidence that feeds directly into detection engineering and hardening baselines under [`../Defensive/`](../Defensive/).

---

## Methodology & Attack-Chain Coverage

All assessments follow a structured Active Directory compromise lifecycle:

1. **Reconnaissance & Enumeration**
   - Network service discovery (LDAP, DNS, Kerberos, SMB, NFS, WinRM, RDP)
   - Domain enumeration (`namingContexts`, SMB/RPC enumeration)
   - Anonymous / misconfigured share discovery (NFS exports, SMB shares)

2. **Initial Access & Credential Access**
   - Kerberos user enumeration (`Kerbrute`)
   - AS-REP Roasting (accounts without pre-authentication)
   - Password spraying & credential reuse validation
   - Kerberoasting (SPN service accounts)

3. **Lateral Movement & Privilege Escalation**
   - Pass-the-Hash (NTLM authentication)
   - WinRM / WMI / SMB execution
   - Abuse of Active Directory privileges (`SeBackupPrivilege`, `diskshadow`, `robocopy /b`)
   - Offline extraction & analysis of `ntds.dit` / `SYSTEM` hives

4. **Domain Compromise & Objective Validation**
   - Live domain credential extraction (`impacket-secretsdump`)
   - Administrator Pass-the-Hash validation
   - Sensitive file / credential object review
   - Evidence capture and sanitization
