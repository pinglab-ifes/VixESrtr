| compile | target | fits | ingress stages | egress stages | SRAM | TCAM | map RAM | tables | Hash Bit | Gateway | VLIW Instr | Stats ALU | Meter ALU | exact xbar B | ternary xbar B | PHV containers | ingress latency |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| base-polka-tofino | tofino | yes | 10/12 | 5 | 114 | 25 | 41 | 48 | 612 | 27 | 43 | 3 | 1 | 171 | 23 | 119 | 230 |
| potmin-tofino | tofino | yes | 12/12 | 3 | 166 | 31 | 51 | 81 | 836 | 51 | 61 | 6 | 3 | 263 | 52 | 150 | 264 |
| base-polka-mpls-tofino | tofino | yes | 9/12 | 4 | 149 | 25 | 41 | 55 | 664 | 33 | 76 | 3 | 1 | 182 | 24 | 161 | 203 |
| pot-mpls-tofino | tofino | no, needs 14 | 14/12 | 6 | 201 | 31 | 51 | 88 |  |  |  |  |  | 278 | 52 | 189 | 252 |
| base-polka-mpolka-tofino | tofino | yes | 11/12 | 6 | 127 | 25 | 46 | 66 | 664 | 42 | 52 | 4 | 1 | 193 | 24 | 122 | 249 |
| pot-mpolka-tofino | tofino | no, needs 13 | 13/12 | 5 | 181 | 30 | 56 | 100 |  |  |  |  |  | 282 | 50 | 152 | 264 |
| base-polka-mpls-mpolka-tofino | tofino | yes | 11/12 | 5 | 166 | 26 | 46 | 76 | 744 | 50 | 94 | 4 | 1 | 209 | 26 | 162 | 245 |
| pot-mpls-mpolka-tofino | tofino | no, needs 15 | 15/12 | 6 | 215 | 31 | 56 | 110 |  |  |  |  |  | 298 | 51 | 191 | 252 |
| base-full-tofino | tofino | yes | 12/12 | 5 | 187 | 26 | 51 | 88 | 784 | 62 | 102 | 5 | 1 | 219 | 28 | 163 | 248 |
| nopot-full-tofino | tofino | yes | 12/12 | 5 | 187 | 26 | 51 | 88 | 784 | 62 | 102 | 5 | 1 | 219 | 28 | 163 | 248 |
| pot-tofino | tofino | no, needs 17 | 17/12 | 6 | 230 | 31 | 61 | 122 |  |  |  |  |  | 311 | 51 | 186 | 234 |
| base-polka-tofino2 | tofino2 | yes | 10/20 | 6 | 113 | 26 | 41 | 49 | 602 | 28 | 41 | 3 | 1 | 167 | 25 | 26 | 244 |
| potmin-tofino2 | tofino2 | yes | 17/20 | 4 | 176 | 31 | 51 | 82 | 826 | 52 | 64 | 6 | 3 | 264 | 50 | 43 | 374 |
| base-polka-mpls-tofino2 | tofino2 | yes | 14/20 | 6 | 147 | 26 | 41 | 56 | 682 | 34 | 81 | 3 | 1 | 180 | 26 | 46 | 320 |
| pot-mpls-tofino2 | tofino2 | yes | 19/20 | 6 | 198 | 31 | 51 | 89 | 906 | 58 | 106 | 6 | 3 | 278 | 54 | 61 | 410 |
| base-polka-mpolka-tofino2 | tofino2 | yes | 10/20 | 8 | 128 | 26 | 46 | 67 | 682 | 43 | 52 | 4 | 1 | 184 | 26 | 27 | 244 |
| pot-mpolka-tofino2 | tofino2 | yes | 18/20 | 6 | 178 | 31 | 56 | 102 | 906 | 68 | 75 | 7 | 3 | 281 | 52 | 46 | 372 |
| base-polka-mpls-mpolka-tofino2 | tofino2 | yes | 14/20 | 8 | 160 | 26 | 46 | 77 | 762 | 51 | 94 | 4 | 1 | 200 | 26 | 49 | 320 |
| pot-mpls-mpolka-tofino2 | tofino2 | yes | 18/20 | 8 | 212 | 31 | 56 | 111 | 986 | 76 | 115 | 7 | 3 | 309 | 55 | 64 | 410 |
| base-full-tofino2 | tofino2 | yes | 16/20 | 8 | 174 | 26 | 51 | 89 | 802 | 63 | 102 | 5 | 1 | 213 | 28 | 56 | 340 |
| nopot-full-tofino2 | tofino2 | yes | 16/20 | 8 | 174 | 26 | 51 | 89 | 802 | 63 | 102 | 5 | 1 | 213 | 28 | 56 | 340 |
| pot-tofino2 | tofino2 | yes | 20/20 | 8 | 227 | 31 | 61 | 123 | 1026 | 88 | 124 | 8 | 3 | 323 | 54 | 68 | 450 |
