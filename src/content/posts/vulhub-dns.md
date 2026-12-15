---
title: "[Vulhub] DNS Zone Transfer"
published: 2026-04-19
description: An analysis of DNS zone data exposed by an unrestricted transfer in the Vulhub lab.
category: VULHUB
tags: [study, vulhub, dns]
draft: false
---

# Vulhub: DNS Zone Transfer

This experiment reproduces the DNS zone transfer scenario in Vulhub. The disclosure is primarily relevant to reconnaissance, an activity that overlaps with open-source intelligence (OSINT) research.

As this was my first experiment with zone transfers, I was initially unsure whether the behavior constituted a vulnerability.

The lab directory contains three images:

`1.png`, `2.png`, and `3.png`.
It also includes a separate `README.md` file.

The environment configuration consists of `docker-compose.yml`, `named.conf.local`, and `vulhub.db`.

--- 

The `.png` images illustrate the use of `dig` and `nmap` in the lab.
Information gathering appears to be the main objective of the exercise.

The following sections review the DNS concepts relevant to the experiment.

---

## DNS Fundamentals
The `Domain Name System` (DNS) resolves domain names to `IP` addresses.
Using `www.google.com` as an example domain, consider three basic types of DNS lookup:

- A record lookup
- CNAME record lookup
- MX record lookup

These examples introduce the basic terminology.
Since `CNAME` and `MX` identify record types, the word “record” is optional when the context is clear.
Cloudflare uses the terms `CNAME record` and `MX record` in its documentation.

I initially found these variations in terminology confusing.

The following definitions summarize the distinctions.
I have repeatedly consulted references for these terms but still find them difficult to recall.

I expect to refer to these notes again.

---
#### A Records
An A record associates a name with an `IPv4` address.
The table illustrates the fields of an `A record`:

| example.com | Record Type | Value | TTL |
|---|---|---|---|
| @ | A | 192.0.2.1 | 14400 |

[Source: Cloudflare](https://www.cloudflare.com/ko-kr/learning/dns/dns-records/dns-a-record/)

The `TTL` (`Time-To-Live`) determines when cached data requires a refresh, helping to prevent routing errors caused by outdated information.
In this `A record` example, the `TTL` value of `14400` represents `14,400` seconds.
This interval is equivalent to `4 hours`.


The symbol `@` denotes the root domain.

---
#### CNAME Records
A translation analogy illustrates the distinction between an address and an alias.
If `DNS` translates a domain name into an IP address,
a `CNAME` maps an alias to a domain name. I initially compared this process to the way Papago handled nicknames in 2018.


This analogy illustrates the relationship rather than defining the protocol.
The alias substitutes one name for another rather than issuing a redirect.

The sources I consulted generally offered the following guidance:
> Do not specify a `CNAME` at the `root domain`.

Most sources agreed on this point.
The `LLM` responses I consulted also cautioned against this configuration.
I intend to examine this behavior independently in a future experiment.
[Source: Cloudflare](https://www.cloudflare.com/ko-kr/learning/dns/dns-records/dns-cname-record/)

---
#### MX Records
The abbreviation refers to the handling of email.
`MX` stands for `Mail eXchange`.

The following passage summarizes the role of these records:

> DNS mail exchange (MX) records direct email to a mail server.
Mail delivery uses the Simple Mail Transfer Protocol (SMTP).
MX records indicate how to route messages.

The definition is brief.
I initially found it difficult to relate that definition to the record format.

The following example shows two MX records:
| example.com | Record Type | Priority | Value | TTL |
|---|---|---|---|---|
| @ | MX | 10 | mailhost1.example.com | 45000 |
| @ | MX | 20 | mailhost2.example.com | 45000 |

I could not use Google Workspace for this test because it required additional account configuration.
Purchasing a domain alone therefore offered little benefit for this experiment.
This limitation discouraged me from writing further about the test.

[Source: Cloudflare](https://www.cloudflare.com/ko-kr/learning/dns/dns-records/dns-mx-record/)

---

## DNS Zones
What constitutes a DNS zone?
The term describes a collection of records.

A `Zone` groups `DNS` information for a domain.
Examples of names within a zone include:

- www
- admin
- git
- mail
- ns1
- ns2

The zone contains records for the domain and its subdomains.

This grouping is central to understanding the scope of the disclosure.

---

One further concept is necessary: how DNS servers exchange zone data.

## Zone Transfer (AXFR)

DNS servers commonly operate in two roles:
primary and secondary.

In a typical deployment, these roles are separate
rather than concentrated on a single server.

A secondary server is itself a **DNS server**
and must therefore respond to DNS queries.

Both servers require the same `zone` data.
An `AXFR` request initiates a transfer of that data.

The transfer allows the servers to synchronize their copies of the zone.

---

## Unrestricted Zone Transfers
A zone transfer normally takes place between one `DNS server` and another.
What happens when an ordinary client requests the same transfer?

The protocol does not inherently determine which clients may request a transfer.
The server must be configured to accept `AXFR` requests only from authorized clients.

The Vulhub lab reproduces a service that omits this restriction.
The result illustrates the extent of the disclosure.

The response exposes the entire `zone`.
A single transfer reveals otherwise hidden `subdomain` names.

Not every service identified in the response necessarily permits direct access.
That limitation does not eliminate the risk of disclosure.

For example, the information could lend credibility to a **phishing email**.
This represents an indirect consequence of the disclosure.

The exposed records may also reveal additional services.
The records alone do not establish whether those services are accessible.

The primary risk is that the disclosure helps identify potential targets.

# Vulhub Lab Results
```bash
bankai@bankai:/dns-zone-transfer$ dig @127.0.0.1 -p 5353 -t axfr vulhub.org; <<>> DiG 9.18.30-0ubuntu0.20.04.2-Ubuntu <<>> @127.0.0.1 -p 5353 -t axfr vulhub.org; (1 server found);; global options: +cmd
vulhub.org.           3600      IN      SOA     ns.vulhub.org. sa.vulhub.org. 1 3600 600 86400 3600
vulhub.org.           3600      IN      NS      ns1.vulhub.org.
vulhub.org.           3600      IN      NS      ns2.vulhub.org.
admin.vulhub.org.     3600      IN      A       10.1.1.4
cdn.vulhub.org.       3600      IN      A       10.1.1.3
git.vulhub.org.       3600      IN      A       10.1.1.4
ns1.vulhub.org.       3600      IN      A       10.0.0.1
ns2.vulhub.org.       3600      IN      A       10.0.0.2
sa.vulhub.org.        3600      IN      A       10.1.1.2
static.vulhub.org.    3600      IN      CNAME   www.vulhub.org.
wap.vulhub.org.       3600      IN      CNAME   www.vulhub.org.
www.vulhub.org.       3600      IN      A       10.1.1.1
vulhub.org.           3600      IN      SOA     ns.vulhub.org. sa.vulhub.org. 1 3600 600 86400 3600;; Query time: 0 msec;; SERVER: 127.0.0.1#5353(127.0.0.1) (TCP);; WHEN: Sun Apr 19 12:07:59 KST 2026;; XFR size: 13 records (messages 1, bytes 322)
```

A future experiment could examine the role of this disclosure in a broader attack chain.
