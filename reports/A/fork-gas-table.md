| # | transaction | gasUsed (receipt) | calldata gas | execution gas | status | tx hash (local fork) |
|---|---|---:|---:|---:|---|---|
| 1 | deploy WitnessedLogClient | 3,040,256 | 294,292 | 2,691,784 | 0x1 | `0xcd958b3bdcefd651d21c176dfc6703122de4fba9796925a911a13a6588e5594e` |
| 2 | WitnessedLogClient.submitHead | 396,449 | 4,860 | 370,589 | 0x1 | `0xf1c4811475f052cb1d43cc658a66ec6389b2cf1f6f63693ffe86ec9420d7de58` |
| 3 | deploy Ed25519Harness | 2,105,659 | 150,860 | 1,901,203 | 0x1 | `0x0440eedd352b3168eed40d436b4873d3f8008f30051d2db725dbeea98cb06be6` |
| 4 | Ed25519Harness.verifyPrepared | 320,103 | 6,308 | 292,795 | 0x1 | `0x1590ede517ff07d627d87a1629d228e95ecb6dd55d1857402af25e6d7e48bba9` |
| 5 | Ed25519Harness.verify | 464,332 | 5,564 | 437,768 | 0x1 | `0xb73bdf3de9b48259001cea387e9dcd572fc44cedd7c68043f452d534e5966922` |
| 6 | WitnessedLogClient.verifyInclusion | 47,652 | 8,792 | 17,860 | 0x1 | `0xfa62514745c15340e9fedffe4a5595898f8f6fe152fc9683328aa59adcf3817f` |
