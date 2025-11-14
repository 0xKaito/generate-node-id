generate-node-id (Go)

Deterministically generate a NodeID from a staking certificate matching `ids.NodeIDFromCert` in `odysseygo`.

Usage

```
# Using env var
NODE_ID_CERT=path/to/staking.crt go run main.go

# Or positional arg
go run main.go path/to/staking.crt   # PEM or DER

# Using a .env file (auto-loaded)
echo "NODE_ID_CERT=path/to/staking.crt" > .env
go run main.go
```

The same certificate always yields the same NodeID.


