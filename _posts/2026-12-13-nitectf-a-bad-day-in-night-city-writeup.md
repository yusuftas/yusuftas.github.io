---
title: "NiteCTF 2026: A Bad Day In Night City Writeup"
date: 2026-12-14
categories: 
  - "forensics"
  - "dump analysis"
tags: 
  - "forensics"
  - "ctf"
  - "nitectf"
  - "android dump analysis"
  - "dump"
---

Following from my previous post: <https://yusuftas.net/posts/nitectf-rosetta-writeup/>, I bring another writeup from NiteCTF 2026 DFIR category: `A Bad Day in Night City`. This time we are given an Android phone dump. For a change, I will share the description here as well, since it relates to what is being asked in the flag:

```
An independent journalist got info about Company X from a whistleblower and was working on a report to expose them, another whistleblower asked him to install an official looking app of Company X, 
it asked for various permissions when he opened it. Suddenly the app was gone and so was all his work related to report from his cloud service.
He sent you all his files to figure out what happened.
```

It sounds like a cool challenge, and spoilers: yes it was. Though there were times I got frustrated due to my incompetence, but we will get to that later. What we need to find is given in the flag format:

* Cloud-service
* Phone number
* Cloud service password
* Cloud service OTP

Sounds easy, just need to find 4 things from the files. If you can't sit down and read this long writeup, feel free to skip to answers and where you can find them: [Final Answers](#final-answers)

## Interesting Apps

Android apps store their data in `data` folder, what a clever name. So just by looking at there we can identify a couple of interesting apps:

* com.aurora.store
* com.beemdevelopment.aegis
* com.emanuelef.remote_capture
* com.kunzisoft.keepass.free
* com.palmtronix.shreddit.v1

Other apps all seemed to be of the form of either `com.android.*` or `com.google.*` . I felt okay ignoring those apps as they seemed to be coming from Android or Google. That is probably not a safe assumption, but it worked out okay in this challenge, as they didn't contain anything we need.

Looking at these apps and searching them online to see what they are, three of them ended up being important for us: `Aegis, Keepass, Shreddit`

## Documents and Files

We can also extract some information from documents and images, they are the usual place for hiding some information. Here are some important ones I identified:

1. `data\media\0\Documents\keepass.kdbx`  This one is an encrypted password storage file from Keepass app. We need to find cloud service password for the flag. Password must be stored inside this, that means `we need to find password to this password storage to find the actual password for the cloud`. Phew, so many passwords are around. 

2. `\data\media\0\Download\PCAPdroid\PCAPdroid_01_Dec_18_43_41.pcap` Interesting, we are indirectly supplied with a PCAP network capture. I will discuss what it contains separately.

3. `data\media\0\DCIM\.trashed-1798720140-delete_this_after_using.png`:
![Password Image](/assets/img/nightcity1.png)
Well, well. We found a password `w3lc0m3_t0_n1ght_c1ty`, what a coincidence. Let's use this to open keepass file and finish the challenge... As if it would be that easy :) Spoilers, it is not the password to keepass file. It actually says auth password, I wonder if that auth refers to an authenticator...

4. `data/com.beemdevelopment.aegis/files/aegis.json`  AEGIS authenticator json file.

5. `local/tmp/frida-server/com.kunzisoft.keepass.free/dump/` Frida dump of keepass - this will be useful

6. `data/com.palmtronix.shreddit.v1/cache/image_manager_disk_cache/9408a7b....` Some cache file from shreddit - a secure file deleter. 

There are more files ofc, but these are the ones we need to use to get the answers. 

## AEGIS.json

Aegis is an authenticator app to generate one time passwords(OTP). Remember the questions? We need to find OTP. So this prompted me to investigate this json file and extract its contents.

Looking at the file, it looks like encrypted:

```json
{
    "version": 1,
    "header": {
        "slots": [
            {
                "type": 1,
                "uuid": "fdb06697-f94c-4c85-9db6-fcfe22b8bd1b",
                "key": "f34ebf6b2422fe595db40bdd2b99b8a479c8100e780b6fb223f1eedea4093bcc",
                "key_params": {
                    "nonce": "9e0538600293b9a23e85418d",
                    "tag": "331d3de620df72e7aa1bb18b4e45b0c7"
                },
                "n": 32768,
                "r": 8,
                "p": 1,
                "salt": "96901c0f99ff8bfe0fff005768b232b8efe7c8660223e986e63407605a750c54",
                "repaired": true,
                "is_backup": false
            }
        ],
        "params": {
            "nonce": "e0405c4581079b9fc639072e",
            "tag": "d9f5878ebb5a2aad8b05bbb99aaf22d5"
        }
    },
    "db": "0YETMNCFQyKBDNSPQNwMRTn\/wGRyG74DCAS5EcSmM7TBobf4xVlEb0\/Vx\/7NJ5JkG7KFV1Fo3zQeNCiAkYRbgNQFf63jPKCa8nQ8opnEkwA8ZsVBn+q\/MDeB31QvVQP4cmLR5818CvSR7ONzdK0H0C1n1cNjGuMNwqmC0aG0hWjyfeRDJlu01AA3mM3Nxx\/TAOQk3ba41V13leeVlVotHzvo9HNTtWlnwtqEHcjsAOFD2Dj9uhFTOY\/\/L7j3c7JJPqVlxo2zpH2\/dydRr4RO+TdkSkBIl08ZhtDqY8SQB+AHL2vl7P1T6CeKkdfQ1+LXnNjRQRf6yt7p5KUrgBfBs83eE4D\/M\/g7PpghZPYYp+O2PsrV6VSvTPlGpQa+dD4kBmENQKCItgBXHMIXhOqFikEUPGGS2s1sEqxTmYc\/\/gX8WU5kXPbZsXccvViKmvJHLI65b\/IHqw3qe8QVj4i\/gbOaGQQaiE28hIoz5aRZVBDXn32r13Qc0K+EaY1AaUlwSenr0oR8E+U8IuRGIQHduajOR6CUKR2Yd5oOqlmopyMB5eewwsRtMdgay5hy3XYP1oEeKgoLKwxMSF2KF9ORgsYcT9T5g2i0+QTeOsFl\/jxztPuG0plHSUPfqsTRSk5maWXXNYjAN+WcU8YsXWNvnO5TmI9sAz+TMwVuhDy5\/3JtWRvTXmX0e5jT6shY5gw9m16AzAsD4bi\/2VBS2Nbgn8MznhSun7NilZEOL\/+JWXQ="
}
```

We need to decrypt this, it seems. Remember your proverbs kids : **`There is always a tool for it`** . And indeed there is a tool to decrypt this vault file: <https://github.com/scollovati/Aegis-decrypt>  We simply use this tool and the password we found above to decrypt it:

```
poetry run python aegis_decrypt.py --vault aegis.json --password w3lc0m3_t0_n1ght_c1ty --output json
```

It is no wonder password image mentioned `auth password`, it was the password for this authenticator. This gives us this decrypted vault file:

```json
{
	"type": "totp",
	"uuid": "9d613a91-bd02-4741-81dc-f6005d51f3ff",
	"name": "6947849385",
	"issuer": "Google",
	"note": "",
	"favorite": false,
	"icon": null,
	"info": {
		"secret": "VDKKYARP4HAEWP2LTKMQUWK4BHE2LV43",
		"algo": "SHA1",
		"digits": 6,
		"period": 30
	},
	"groups": []
}

```

Yaaay, we found the phone number `6947849385` and a secret key SHA to generate one time passwords: `VDKKYARP4HAEWP2LTKMQUWK4BHE2LV43` . Spoilers: This sha key is a fake, this is not the one used for generating the OTP we need for flag. Let's just say I found out this rather quickly, just maybe 3-4 hours wasted and hundreds of wrong flags tested.....

## PCAP file

Normally DFIR challenges hide stuff in network packets that you need to follow TCP streams etc. This time this PCAP file didn't contain much information. We notice a few things that can help us:

1. Runs from 2026-12-01 13:13:45 UTC to 2026-12-01 13:14:42 UTC. What this means is it is roughly 70 or so seconds long. Referring back to OTP stuff which generates a new OTP every 30 seconds, this gives us 3 different 30 seconds periods that could be used to generate a OTP. Because OTP is time dependent, we might be able to use the time in this PCAP to generate OTP.

2. We can see traffic to Microsoft stuff: `live.com login.microsoftonline.com SharePoint` etc. This could be an indication that Cloud service we get asked is Microsoft or something related to it.

That is about it, I don't think I noticed anything else in the pcap.

## KEEPASS

Keepass stores passwords, it is a really good candidate to check for the password we need to find. But how do we open the keepass kdbx file? Remember your proverbs: `There is always a tool for it`. keepassxc-cli that comes with `KeePassXC` can be used to read keepass database files. But there is a catch: it is password protected, we need to find its password to read passwords in it. 

Good news is we are given a frida dump of keepass. That means somewhere in that dump, we maybe able to find the password in strings. Unfortunately there are many dumps and many strings:

```
cat *.data | strings -n 20 > ascii.txt
cat *.data | strings -el -n 20 > utf16.txt
```

We extract all the strings of at least length 20. I tried to limit strings by using a longer length while hoping the password would be at least that long. UTF strings had much less strings than other, and skimming through the strings I found the wall of passwords:

![Keepass passwor](/assets/img/nightcity2.png)

Great, we found a password! I guess due to how Android stores text, we can see a type trail. Thanks to that it was kind of easy to spot.

Next we read the keepass database and use `y0u_byp4ss3d_th3_bl4ckw4ll` as the password whenever asked:

```
keepassxc-cli ls data/media/0/Documents/keepass.kdbx

Microsoft
Templates/
```

We got two folders of passwords. Templates were empty. Reading Microsoft, and remember to use -s option otherwise passwords are not displayed:

```
keepassxc-cli show -s data/media/0/Documents/keepass.kdbx Microsoft

Title: Microsoft
UserName: iwilljournalyou@outlook.com
Password: n3tw4tch_w1ll_c4tch_y0u
URL:
Notes:
Uuid: {f44fc5c1-ab43-51bd-b646-9be164a13993}
Tags:
```

Progress! This gives us the potential cloud service: `Microsoft` and cloud service password `n3tw4tch_w1ll_c4tch_y0u`. 

## Shreddit Cache

We are getting close to figuring out everything, just one more piece left before we solve this puzzle. There is an image cache file in `data/com.palmtronix.shreddit.v1/cache/image_manager_disk_cache/` well they are not cache, but more like deleted files' thumbnails maybe. File extension is .0 but they are just png files. Renaming and opening one of them reveals this QR code:

![QR](/assets/img/nightcity3.png)

My phone couldn't read it :( I tried some tools and they failed to read it. I was about to lose my confidence in the proverb `There is always a tool for it` , then I tried an online one: <https://scanqr.org/> It worked without any issues and gave me this:

`otpauth-migration://offline?data=CkQKFI5lWVJPuR3pBhT09LLCY6txBqCIEhtpd2lsbGpvdXJuYWx5b3VAb3V0bG9vay5jb20aCU1pY3Jvc29mdCABKAEwAhABGAEgACjukfLnBA%3D%3D`

## OTP

After a bit research, this is Google Authenticator's export URI format, URL encoded base64 wrapped protocol buffer:

![Protobuf](/assets/img/nightcity_chef1.png)

Reading on the format of data, we can properly extract the sha secret key using cyber chef by decoding bytes 4 to 24:

![New Key](/assets/img/nightcity_chef2.png)

I love Cyber Chef, every CTF I find out it can do another thing I never knew it could. Also later on I found this another specific tool (remember `there is always a tool for it`) <https://otpauthdecoder.totalbits.com/> That you can use to give the otpauth link and it will extract the secret for you: `RZSVSUSPXEO6SBQU6T2LFQTDVNYQNIEI`

Great we got another secret! That gives us two potential secrets, and 3 time frames from PCAP: so totally 6 possible OTP candidates. Don't be like me though, after finding the first secret, get so fixated on it that you don't realize there are other files that could have another secret...

But how do we generate OTP? Glad you asked, not sure if you heard this proverb before: `There is always a tool for it` :)  Unfortunately I couldn't use Cyber chef's OTP generator, its input wasn't really suitable for generating an OTP in the past time, but I found `oathtool` that worked quite easy in past time inputs:

```
oathtool --totp -b --now "2026-12-01 13:14:02 UTC" RZSVSUSPXEO6SBQU6T2LFQTDVNYQNIEI
097047
```
After generating and trying different combinations of flags, I found that the key from QR code was the right one, here are all potential OTP candidates I generated:


| TOTP window (UTC, Dec 1 2026) | Fake key (Aegis) `VDKKYARP4HAEWP2LTKMQUWK4BHE2LV43` | Real key (Shreddit QR) `RZSVSUSPXEO6SBQU6T2LFQTDVNYQNIEI` |
|---|---|---|
| 13:13:30 – 13:13:59 | 801715 | 713466 |
| **13:14:00 – 13:14:29** | 840389 | **097047** ✅ |
| 13:14:30 – 13:14:59 | 582230 | 055215 |

## Final Answers

Alright, let's wrap this up. After trying some combinations, I finally got the flag accepted:

1. Cloud service: `Microsoft` Note that it had to be uppercase, flag checker is case sensitive. Author was kind enough to confirm that it should be used however I found it in a ticket. And I found it in keepass with uppercase.

2. Phone number: `6947849385` Found it in the decrypted Aegis json file.

3. Cloud service password: `n3tw4tch_w1ll_c4tch_y0u` From the keepass file

4. OTP: `097047` generated by using secret key from QR code and timestamp from the PCAP.

And this gave us the flag: `nite{Microsoft_6947849385_n3tw4tch_w1ll_c4tch_y0u_097047}`

Cool challenge, jokes aside I enjoyed the puzzle hunt, finding pieces and combining them. I learned quite a bit of things, and most importantly: `there is always a tool for it` :) Honestly it was fun and informative, see you in the next one. As always, keep learning!





