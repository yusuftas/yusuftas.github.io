---
title: "NiteCTF 2026: Rosetta Forensics Writeup"
date: 2026-12-13
categories: 
  - "forensics"
  - "mac"
tags: 
  - "forensics"
  - "ctf"
  - "nitectf"
  - "e01"
  - "ldif"

---

Short writeup for verification, to be extended later on.

## LDIF Files

In LDIF files we can see an unusual creator name: m.ortiz:

![Rosetta1](/assets/img/rosetta1.png)

She looks like mounting k.novak from the given network address:

![Rosetta2](/assets/img/rosetta2.png)

Another shady looking automount from m.ortiz with key s.pierce and this time we can see a path traversal kind of string there as well:

![Rosetta3](/assets/img/rosetta3.png)

With this we probably got most of the answers already:

1. Account used to make the unauthorized changes:  `m.ortiz`
2. Automount entry used for execution `s.pierce or k.novak` . Looking at the timestamps, k.novak came first, so it probably staged something through that p file.  For execution we are looking at `s.pierce` with that path traversal string there. At the worst case we can try both :)
3. Timestamp:  Traversal string indicates that was the actual attack execution, so from the previous image we can see the timestamp 20261127083000Z

## CVE

Finding the CVE is straightforward. We already know attack involves MAC, automount, path traversal. Quick google search reveals this repository: <https://github.com/redinpulse/CVE-2026-84568/> There is even a PoC there which involves certain strings we can use for grepping stuff:

```
TRAVERSAL_PREFIX = "nfs/../../../home/"  # runtime-validated 3-dot form
HELPER_PREFIX = "/sbin/mount_"
```

4. CVE: CVE-2026-84568

## Path Traversal Payload

This is the part where I spent the most of the time. After I solved it, I kind of realize, we probably could have solved this without even using the big image file. Referring back to ldif files:

```
dn: automountKey=s.pierce,automountMapName=auto_home,dc=haldenbrook,dc=internal
automountKey: s.pierce
automountInformation: -fstype=nfs/../../../home/k.novak/p,rw,soft,intr 192.168.72.100:/tmp
objectClass: automount
structuralObjectClass: automount
entryUUID: 74d0d314-883b-1041-90ac-43593a326ae5
creatorsName: uid=m.ortiz,ou=People,dc=haldenbrook,dc=internal
createTimestamp: 20261127083000Z
entryCSN: 20261127083000.000000Z#000000#000#000000
modifiersName: uid=m.ortiz,ou=People,dc=haldenbrook,dc=internal
modifyTimestamp: 20261127083000Z
entryDN: automountKey=s.pierce,automountMapName=auto_home,dc=haldenbrook,dc=internal
subschemaSubentry: cn=Subschema
hasSubordinates: FALSE
```

Well now it looks much easier, oh boy I spent like hours trying to read logs. We can clearly see the payload right there: `nfs/../../../home/k.novak/p`

And this gives us the flag: 

`nite{m.ortiz_s.pierce_CVE-2026-84568_20261127083000Z_nfs/../../../home/k.novak/p}`

### My way

Well, I spent all the hours on this, so why not put some notes here, right? It was a bit of a rabbit hole, so I will just summarize it here:

1. Logs are kept in /private/var/db/diagnostics
2. Load the E01 image in FTK Imager, look at the DATA partition and navigate to log folder
3. See there are lots of files there and cry...
4. Find this tool:  <https://github.com/ydkhatri/mac_apt> to extract the unified logs from image as log archieve
5. Then realize extracted tools are compressed, you can't grep shit, cry again...
6. Find another tool to process those logs ...
7. And finally search for strings in logs to find this entry:

```
{"subsystem":null,"category":null,"thread_id":58732,"pid":1959,"euid":0,"persona_id":null,"library":"/usr/libexec/automountd","library_uuid":"1B00795420C63FA8997BAB3E0B0DEE00","activity_id":0,"parent_activity_id":null,"time":1.7968346628581588e+18,"timestamp":"2026-12-09T16:44:22.858158848Z","event_type":"Log","log_type":"Default","process":"/usr/libexec/automountd","process_uuid":"1B00795420C63FA8997BAB3E0B0DEE00","message":"Can't stat mount program /sbin/mount_nfs/../../../home/k.novak/p: No such file or directory","format_string":"Can't stat mount program %s: %m","boot_uuid":"71798B780A1945F19CDD2FAC3141DC29","timezone_name":"Los_Angeles","evidence":"/mnt/c/REPO/CTF/nite/rosetta/uniflogs/Export/UNIFIEDLOGEXPORT/Persist/000000000000005f.tracev3","message_flags":["HasPrivateData","MainExe"]}
```

And see it has the same kind of payload from ldif files:  `/sbin/mount_nfs/../../../home/k.novak/p` And then you remember the PoC and nfs in the traversal prefix... And you realize, you just had to use nfs in the payload when submitting the flag... Then cry more...

Jokes aside, it was fun and informative, thanks for the challenge <3
  