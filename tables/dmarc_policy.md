# DMARC policy

Share of 613 measured domains. 8 have a strict parent policy but an effective policy of `none`.

| DMARC policy | domains | share |
|---|---|---|
| `reject` — requests rejection | 138 | 22.5% |
| `quarantine` — requests quarantine | 135 | 22.0% |
| `none` — requests neither | 117 | 19.1% |
| no DMARC record at all | 208 | 33.9% |
| record published but malformed | 15 | 2.4% |

Unprotected (`none`, absent or malformed): 340 of 613 = 55.5%

Collapsed to the institution, counting one unprotected only when none of its measured domains requests rejection or quarantine: 332 of 605 = 54.9%
