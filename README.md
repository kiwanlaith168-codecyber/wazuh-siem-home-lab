# Wazuh SIEM Home Lab

A home SIEM lab built with Wazuh 4.14.11. A Windows 11 endpoint was monitored, failed logons and account changes were simulated on my own machine, and a custom correlation rule was written to detect brute force.

## Architecture

| Component | Details |
|---|---|
| Wazuh server (manager, indexer, dashboard) | Prebuilt OVA in VirtualBox, bridged network |
| Monitored endpoint | Windows 11 Pro with Wazuh agent 4.14.11 |
| Agent to server | TCP 1514 (events), 1515 (enrollment) |

## What I did

1. Imported the Wazuh OVA into VirtualBox and opened the dashboard.~
2. Deployed the Windows agent and confirmed it became **Active**.
3. Simulated activity on my own laptop: failed logons (locked screen, wrong password) and creating then deleting a local user (`net user`).
4. Reviewed the alerts in Threat Hunting and the MITRE ATT&CK dashboard.
5. Wrote a custom rule to detect repeated failed logons.

## Custom rule

```xml
<group name="local,windows,brute_force,">
  <rule id="100100" level="12" frequency="5" timeframe="60">
    <if_matched_sid>60122</if_matched_sid>
    <description>Possible brute force: 5 failed Windows logons within 60 seconds</description>
    <mitre>
      <id>T1110</id>
    </mitre>
  </rule>
</group>
```

Rule `60122` (Logon failure, level 5) is the built-in Windows rule. My rule fires a level 12 alert when it triggers 5 times within 60 seconds, mapped to MITRE ATT&CK **T1110 (Brute Force)**.

## Results

- The built-in rule logged each failed logon at level 5.
- On the fifth failure within 60 seconds, rule **100100** fired at **level 12**.
- The alerts were mapped to MITRE techniques (Brute Force, Valid Accounts, and others).

![Agent active](screenshots/01-agent-active.png)
![Overview](screenshots/02-overview-level12.png)
![Alert timeline](screenshots/03-alert-timeline.png)
![MITRE ATT&CK](screenshots/05-mitre.png)

## What I learned

- How a SIEM pipeline works: agent, collection, rule matching, alert, dashboard.
- Writing a frequency-based correlation rule and mapping it to MITRE ATT&CK.
- Telling baseline noise (the initial SCA scan) from real detections.

## Notes

All activity was simulated on my own machines in a closed lab.

## Next steps

- Add a Linux agent and detect SSH brute force.
- Add more custom rules (new account creation, privilege use).
- Build a lightweight SIEM with an Arabic (RTL) interface.
