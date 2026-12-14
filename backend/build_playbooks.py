"""Writes data/playbooks.json: short hand-written response playbooks. They are SUMMARIES by the project author, built from the NIST SP 800-61 Rev. 2
incident-handling phases (preparation, detection and analysis, containment/eradication/recovery, post-incident activity) and from the mitigation and
detection advice on the linked ATT&CK pages. They are not quotations. Review them against the linked sources before relying on them."""
import json, pathlib
NIST = "https://csrc.nist.gov/pubs/sp/800/61/r2/final"
ATT = lambda t: "https://attack.mitre.org/techniques/" + t.replace(".", "/") + "/"
PUB = "LENz knowledge base (author's summary of NIST SP 800-61 Rev. 2 and ATT&CK mitigations)"

PB = [
 dict(id="PB-GENERIC", title="General incident handling: contain, investigate, eradicate, recover", url=NIST, techniques=[],
  keywords="incident response containment eradication recovery isolate preserve evidence escalate analyst triage generic suspicious unknown",
  phases={
   "Contain": ["Isolate the affected host, account or network segment, but keep systems powered on so volatile evidence is not lost.",
               "Record who did what and when from the moment of detection, and keep that log for the final report."],
   "Investigate": ["Preserve evidence first: copy relevant logs, take a disk or memory image where policy allows, and hash any suspicious files.",
                   "Establish scope by searching for the same indicators (addresses, accounts, file names, hashes) across other systems and log sources."],
   "Remediate": ["Remove the cause only after evidence is captured: delete malicious files, disable abused accounts, close the exploited weakness.",
                 "Reset credentials and rotate secrets that were exposed on affected systems."],
   "Recover": ["Restore from a known-good state, return systems to service in stages, and monitor closely for repeat activity.",
               "Hold a short post-incident review and update detections, playbooks and access controls with what was learned."]}),
 dict(id="PB-BRUTE", title="Brute force and password guessing against remote logins", url=ATT("T1110"), techniques=["T1110", "T1078"],
  keywords="brute force password guessing spraying failed login failed logins repeated authentication ssh rdp vpn root administrator login success after failures credential stuffing",
  phases={
   "Contain": ["Block the attacking source address at the firewall or proxy, and rate-limit the affected login service.",
               "If any login succeeded after the failures, treat that account as compromised: end its sessions and lock or disable it until reviewed."],
   "Investigate": ["Pull authentication logs around the first failure and the first success, and confirm the source, method and time.",
                   "Review what the session did after login: commands run, new keys or users, scheduled tasks, files touched, outbound connections.",
                   "Search other hosts and services for the same source address or the same targeted account names."],
   "Remediate": ["Reset passwords for accounts that were guessed or exposed, and require multi-factor authentication, especially on internet-facing services.",
                 "Set account lockout or throttling after repeated failures, and disable direct root or administrator login over remote protocols."],
   "Recover": ["Restore the host from a known-good state if persistence was found, then monitor the account and source for further attempts."]}),
 dict(id="PB-WEBSHELL", title="Web shell or malicious file upload on a web server", url=ATT("T1505.003"), techniques=["T1505.003", "T1190"],
  keywords="web shell webshell upload php jsp aspx cmd.php file upload web server post request remote code execution exploit public-facing application",
  phases={
   "Contain": ["Take the upload endpoint or the web server out of rotation, or restrict access to it, so the shell cannot be used further.",
               "Block the source address of the upload and any addresses seen calling the new file."],
   "Investigate": ["Preserve a copy of the suspicious file, hash it, and review web access logs for every request to it and what those requests returned.",
                   "Check the web server's user, recent file changes under the web root, new accounts, scheduled tasks and outbound connections from the server.",
                   "Find the weakness that allowed the upload: vulnerable component, missing validation or exposed admin function."],
   "Remediate": ["Remove the shell after evidence is captured, and patch or fix the weakness that allowed the upload.",
                 "Restrict allowed upload types, store uploads outside the web root, and run the web server with minimal privileges."],
   "Recover": ["Rebuild the server from a trusted image if the shell was executed, rotate credentials and secrets stored on it, and monitor for re-upload attempts."]}),
 dict(id="PB-C2", title="Command-and-control beaconing from an internal host", url=ATT("T1071.001"), techniques=["T1071.001", "T1573", "T1095"],
  keywords="beacon beaconing c2 command and control periodic interval callback https post outbound connection workstation malware implant heartbeat dns tunneling",
  phases={
   "Contain": ["Isolate the host from the network but keep it powered on so memory evidence is preserved.",
               "Block the destination address, domain and any matching traffic pattern at the proxy and firewall."],
   "Investigate": ["Identify the process that opens the connections (EDR process tree or netstat) and capture its hash and parent process.",
                   "Search proxy, DNS and firewall logs for other hosts contacting the same destination, and check the destination's reputation and certificate.",
                   "Look for the initial access, such as a recent download, attachment or exploited service, and for persistence on the host."],
   "Remediate": ["After imaging, remove the malware and its persistence mechanisms, and reset credentials used on the host.",
                 "Add the indicators to blocklists and detection rules so repeat beacons are caught."],
   "Recover": ["Reimage the workstation from a trusted build and watch for the same beacon pattern for several days."]}),
 dict(id="PB-PRIVESC", title="Privilege escalation on a Linux or Unix host", url=ATT("T1548.003"), techniques=["T1548.003", "T1548.001", "T1068"],
  keywords="privilege escalation sudo root shell suid setuid binary service account elevated permissions /tmp linux privileged execution sudoers",
  phases={
   "Contain": ["Isolate the host and keep it powered on to preserve memory, and disable the credentials of the account that escalated."],
   "Investigate": ["Preserve and hash any new or changed binaries, especially files with the setuid bit, and compare setuid files with a known baseline.",
                   "Review the sudo configuration that let the account reach a root shell, and the commands run as root.",
                   "Work out how the account was compromised: application logs, recent deployments, exposed secrets, remote logins."],
   "Remediate": ["After evidence capture, remove the unauthorised binaries and the setuid bit they relied on.",
                 "Tighten sudo rules so the account cannot run a shell or arbitrary commands, remove passwordless rules, and rotate every secret the account held."],
   "Recover": ["Rebuild the host if a root-level compromise cannot be ruled out, and add detections for new setuid files and sudo-to-shell activity."]}),
 dict(id="PB-MALEXEC", title="Suspicious process or script execution on an endpoint", url=ATT("T1059"), techniques=["T1059", "T1204", "T1105"],
  keywords="malware malicious process powershell script command line encoded command macro execution payload dropper download trojan suspicious executable endpoint antivirus detection",
  phases={
   "Contain": ["Isolate the endpoint from the network and stop or suspend the suspicious process only if EDR guidance allows, preserving a memory capture first where possible."],
   "Investigate": ["Collect the process tree, command line, file hashes and parent process, and check the hashes against internal and public reputation sources.",
                   "Find how it arrived: email attachment, download, removable media or another host, and search for the same file or command elsewhere.",
                   "Check for persistence such as scheduled tasks, services, registry run keys and startup items."],
   "Remediate": ["Remove the malicious files and persistence after imaging, and reset credentials that were used or cached on the endpoint.",
                 "Block the hashes, domains and addresses involved, and tighten script execution controls where policy allows."],
   "Recover": ["Reimage the endpoint if integrity is uncertain, and monitor for the same behaviour on other endpoints."]}),
 dict(id="PB-PHISH", title="Phishing email and credential harvesting", url=ATT("T1566"), techniques=["T1566", "T1566.001", "T1566.002"],
  keywords="phishing email attachment malicious link spearphishing credential harvesting fake login page user clicked reported message sender spoof",
  phases={
   "Contain": ["Remove the message from all mailboxes and block the sender, sending domain and any linked domains.",
               "For users who clicked or opened it, reset passwords and end active sessions right away."],
   "Investigate": ["Collect the original message with headers, the link targets and any attachment, and detonate or analyse them in a safe environment.",
                   "Find every recipient and every user who clicked, replied or entered credentials, using mail and proxy logs.",
                   "Check sign-in logs for the affected accounts for logins from unusual places or new mail-forwarding rules."],
   "Remediate": ["Require multi-factor authentication for exposed accounts, remove malicious mailbox rules, and revoke tokens issued during the exposure."],
   "Recover": ["Tell affected users what happened, and add the indicators to email filtering and awareness training."]}),
 dict(id="PB-RANSOM", title="Ransomware or mass file encryption", url=ATT("T1486"), techniques=["T1486", "T1490", "T1489"],
  keywords="ransomware encryption encrypted files ransom note mass file modification shadow copy deletion backup deletion extension changed lockbit data encrypted for impact",
  phases={
   "Contain": ["Disconnect affected hosts and shares from the network immediately, and disable the accounts and remote access paths the attacker used.",
               "Protect backups by isolating the backup system and checking they have not been encrypted or deleted."],
   "Investigate": ["Identify the first affected host, the ransomware family from the ransom note and file extension, and the entry point.",
                   "Check for signs of data theft before encryption, such as large outbound transfers, because stolen data changes legal and notification duties."],
   "Remediate": ["Remove the attacker's access and persistence, reset all potentially exposed credentials including privileged and service accounts.",
                 "Involve management, legal and, where required, law enforcement and regulators early."],
   "Recover": ["Rebuild affected systems from clean images and restore data from verified, offline backups, in priority order, before reconnecting them."]}),
 dict(id="PB-EXFIL", title="Data exfiltration to an external destination", url=ATT("T1041"), techniques=["T1041", "T1567", "T1048"],
  keywords="data exfiltration large upload outbound transfer cloud storage archive compressed zip dns exfil unusual egress data theft sensitive files copied external",
  phases={
   "Contain": ["Block the destination at the firewall or proxy, and suspend the account or host doing the transfer."],
   "Investigate": ["Measure what left: volume, time window, destination and protocol, using proxy, firewall and cloud logs.",
                   "Identify which files or databases were accessed or staged (for example archives created before the transfer) and who they belong to.",
                   "Determine whether the actor was an insider, a compromised account or malware, from the account's recent logins and activity."],
   "Remediate": ["Remove the access path used, rotate affected credentials, and restrict outbound transfers and unsanctioned storage services.",
                 "Involve legal and data-protection staff to decide on notification duties."],
   "Recover": ["Restore normal access in stages and add data-loss and egress-volume alerts for the data that was exposed."]}),
 dict(id="PB-LATERAL", title="Lateral movement between internal hosts", url=ATT("T1021"), techniques=["T1021", "T1021.001", "T1021.002", "T1570"],
  keywords="lateral movement remote desktop smb psexec admin share remote service wmi winrm internal login multiple hosts pass the hash pivot",
  phases={
   "Contain": ["Isolate the source and destination hosts and disable the account used for the movement."],
   "Investigate": ["Map the path: list every host the account or source address touched, with times, using authentication and network logs.",
                   "Check each host for new services, scheduled tasks, tools copied over and remote-execution artefacts.",
                   "Find the host where the attacker first gained access, since that is where the root cause is."],
   "Remediate": ["Reset credentials for every account used, limit administrative access between workstations, and block remote-administration protocols that are not needed."],
   "Recover": ["Rebuild hosts where attacker tools or persistence were found, and add alerts for unusual remote logins and admin-share use."]}),
 dict(id="PB-CREDDUMP", title="Credential dumping and theft", url=ATT("T1003"), techniques=["T1003", "T1003.001", "T1555"],
  keywords="credential dumping lsass mimikatz sam ntds password hash memory dump procdump credential theft stored credentials browser credentials ticket kerberoasting",
  phases={
   "Contain": ["Isolate the host where credentials were dumped, and disable or force password changes for accounts that were logged on to it."],
   "Investigate": ["Identify the tool and process that read credential material, and which accounts (local, domain, service, admin) were present on the host.",
                   "Look for use of those accounts elsewhere after the dump, from authentication logs, since stolen credentials are usually reused quickly."],
   "Remediate": ["Reset every exposed credential, starting with privileged and service accounts, and reset ticket-granting credentials if domain accounts were exposed.",
                 "Enable protections that stop credential theft from memory, and reduce cached and administrative logins on workstations."],
   "Recover": ["Reimage the host and monitor the exposed accounts for unusual activity for several weeks."]}),
]

def main():
    docs = []
    for p in PB:
        steps = "; ".join(f"{ph}: " + " ".join(s) for ph, s in p["phases"].items())
        docs.append({"id": p["id"], "kind": "playbook", "title": "LENz playbook: " + p["title"], "publisher": PUB, "url": p["url"],
                     "techniques": p["techniques"], "phases": p["phases"], "text": p["title"] + ". " + p["keywords"] + ". " + steps})
    out = {"source": "LENz playbooks", "version": "1.0", "count": len(docs), "docs": docs}
    path = pathlib.Path(__file__).parent / "data" / "playbooks.json"
    path.write_text(json.dumps(out, ensure_ascii=False, indent=1), encoding="utf-8")
    print(f"{len(docs)} playbooks -> {path}")
main()
