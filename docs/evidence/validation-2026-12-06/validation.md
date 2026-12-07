| Scenario | Detection | Expected | Window | Rows for key | Result |
|---|---|---|---|---|---|
| w1_attack_burst | W1 | FIRE | 19:10–19:15 | 1 | PASS |
| w1_near_miss | W1 | SILENT | 19:20–19:25 | 0 | PASS |
| w2_unblocked_anomaly | W2 | FIRE | 19:30–19:35 | 3 | PASS |
| w2_blocked_anomaly | W2 | SILENT | 19:36–19:40 | 0 | PASS |
| w3_cred_stuffing | W3 | FIRE | 19:40–19:50 | 1 | PASS |
| w3_login_rush | W3 | SILENT | 19:50–20:00 | 0 | PASS |
| w4_scanner | W4 | FIRE | 20:00–20:10 | 1 | PASS |
| w4_near_miss | W4 | SILENT | 20:10–20:20 | 0 | PASS |
| w5_scraper | W5 | FIRE | 20:20–20:30 | 1 | PASS |
| w5_partner_feed | W5 | SILENT | 20:30–20:40 | 0 | PASS |

| Detection | Full 2-hour range: rows | Rows outside positive window | Result |
|---|---|---|---|
| W1 | 1 | 0 | PASS |
| W2 | 3 | 0 | PASS |
| W3 | 1 | 0 | PASS |
| W4 | 1 | 0 | PASS |
| W5 | 1 | 0 | PASS |
