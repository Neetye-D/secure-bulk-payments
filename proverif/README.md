# ProVerif model of the batch protocol

Formal check of the protocol built in Phases 4, 5 and 8 (encrypt, sign, store, verify, approve),
using ProVerif as in the Week 8 lab. The storage layer (Blob Storage, MongoDB) is the attacker's
channel; Key Vault and the VM are trusted (report section 3.6); the attacker also owns a registered
maker account.

| File | Design | Expected result |
|---|---|---|
| `bulkpay_batch.pv` | as built: batch id in the AES-GCM AAD **and** in the signed data | secrecy true, origin true, replay false |
| `variant_b_sig_without_id.pv` | signature over the ciphertext only, AAD still binds the id | secrecy true, origin true, replay false |
| `variant_c_no_binding.pv` | neither binding | secrecy true, **origin false** (attack: signed ciphertext moved to another batch id) |

Run: `proverif bulkpay_batch.pv | grep RESULT`

The replay query is false in every variant: ProVerif has no database, so it cannot see the
unique index on the batch fingerprint that blocks replays (tested on the VM instead).
