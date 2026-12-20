#!/usr/bin/env python3
"""Generate synthetic domain/TXT lines to test the importer and the search speed.
usage: gen_test_data.py OUTFILE ROWS"""
import random, sys
out, n = sys.argv[1], int(sys.argv[2])
random.seed(7)
inc = ["_spf.google.com","sendgrid.net","spf.protection.outlook.com","mailgun.org","amazonses.com",
       "_spf.salesforce.com","servers.mcsv.net","spf.mandrillapp.com","mail.zendesk.com","spf.brevo.com"]
tlds = ["com"]*50+["net"]*8+["org"]*6+["de","uk","fr","io","co","ma","info","shop","app"]
pol = ["-all"]*30+["~all"]*55+["?all"]*3+["+all"]
def spf():
    parts=["v=spf1"]
    if random.random()<.5: parts.append("a")
    if random.random()<.4: parts.append("mx")
    for _ in range(random.choice([0,0,1,1,1,2,3,5])): parts.append("include:"+random.choice(inc))
    for _ in range(random.choice([0,0,0,1,2])):
        parts.append("ip4:%d.%d.%d.%d"%(random.randint(1,223),random.randint(0,255),random.randint(0,255),random.randint(1,254)))
    parts.append(random.choice(pol)); return " ".join(parts)
layouts=[lambda d,s:f'{d};"{s}"', lambda d,s:f'{d}\tTXT\t"{s}"', lambda d,s:f'{d},{s}', lambda d,s:f'{d} {s}']
L = layouts[int(sys.argv[3])] if len(sys.argv)>3 else None
with open(out,"w") as f:
    for i in range(n):
        d="%s%d.%s"%(random.choice(["shop","mail","blog","web","info","acme","best","my"]),i,random.choice(tlds))
        s=spf()
        r=random.random()
        if r<.08: f.write(f'{d};"google-site-verification=abc{i}"\n'); continue   # not spf, must be skipped
        if r<.10: s=s.replace(" ",'" "',1)                                        # chunked TXT value
        f.write((L or random.choice(layouts))(d,s)+"\n")
