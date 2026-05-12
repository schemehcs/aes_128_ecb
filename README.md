# aes_128_ecb
--------------------------
this is an exploration in how aes works, a learning project.

pure rust, no machine inst, no optimization or auditing has been performed.

use as your own risk.

## encryption
```
cargo run -- -m=enc -k=000102030405060708090a0b0c0d0e0f -f=/tmp/helloworld
Xy00oD8cj2TZkbq6AzDO3A==
```

## decryption
```
cargo run -- -m=dec -k=000102030405060708090a0b0c0d0e0f -f=/tmp/helloworld_encrypted
Hello, world!
```

