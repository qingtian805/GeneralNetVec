import os, sys
sys.path.append(f"{os.path.abspath(".")}")

from scapy.all import *
import net_vec as nv

print(nv.__all__)

with open("tests/test.pcap", "rb") as f:
    pkt_list = rdpcap(f)

alg = nv.NetAlg()
nv.cfg.set_pkt_list(pkt_list, pkt_list[0].time)

t = nv.Unit()
t.initialize()

print(t.mal[0][0] - pkt_list[0].time)

t.restrict()

print(t.mal)
print(t.craft)

r = t.rebuild()

r[0].show()

print(nv.EPSILON)

# for name, value in cfg.__dict__.items():
#     print(name, value)

# print()

# for name, value in alg.__dict__.items():
#     print(name, value)

# print(cfg == alg.cfg)

# cfg.pkt_num = 20

# print(cfg == alg.cfg)