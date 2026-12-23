| compile | target | fits | ingress stages | egress stages | SRAM | TCAM | map RAM | tables | Hash Bit | Gateway | VLIW Instr | Stats ALU | Meter ALU | exact xbar B | ternary xbar B | PHV containers | ingress latency |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| potmin-tofino (c-polka-pot.sh) | tofino | yes | 12/12 | 3 | 166 | 31 | 51 | 82 | 836 | 52 | 62 | 6 | 3 | 265 | 52 | 150 | 264 |
| pot-mpls-mpolka-tofino2 (c-polka-pot-t2.sh) | tofino2 | yes | 18/20 | 8 | 212 | 31 | 56 | 113 | 986 | 78 | 117 | 7 | 3 | 312 | 55 | 64 | 410 |
| pot-tofino2 (c-polka-pot-t2full.sh, experimental) | tofino2 | yes | 20/20 | 8 | 227 | 31 | 61 | 125 | 1026 | 90 | 125 | 8 | 3 | 326 | 54 | 68 | 450 |
