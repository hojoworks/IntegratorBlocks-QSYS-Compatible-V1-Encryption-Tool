# Q-SYS Plugin Encryption Tool - A Dependency Free Implementation in Both PowerShell & Bash

## Provenance and Reverse-Engineering Note

For provenance please see the [documentation project](https://github.com/hojoworks/IntegratorBlocks-QSYS-Compatible-V1-Encryption-Tool-Clean-Room-Docs).

## Usage

### Bash Implementation
```bash
# Make executable (first time)
chmod +x implementation/encrypt_plugin.sh

# Encrypt a plugin
./implementation/encrypt_plugin.sh encrypt input.qplug output.qplugx

# Validate encrypted file
./implementation/encrypt_plugin.sh validate encrypted.qplugx

# Show help
./implementation/encrypt_plugin.sh help
```

### PowerShell Implementation  
```powershell
# Encrypt a plugin
.\implementation\encrypt_plugin.ps1 encrypt input.qplug output.qplugx

# Validate encrypted file
.\implementation\encrypt_plugin.ps1 validate encrypted.qplugx

# Show help
.\implementation\encrypt_plugin.ps1 help
```

### Requirements
- **Bash version:** `openssl`, `base64` (standard on all Unix systems)
- **PowerShell version:** .NET Framework/Core (built-in cryptography)

## License & Attribution

### This Implementation
This **clean room implementation** is released under the **MIT License** - see [LICENSE](LICENSE) file.

## Acknowledgments

- **QSC** for the original Tool
- **OpenSSL Project** for cryptographic primitives
- **Q-SYS Community** for plugin development ecosystem

---

**Disclaimer:** This is an independent reverse engineering effort for interoperability purposes. Q-SYS, Q-SYS Designer, and related trademarks are property of QSC, LLC. This project is not affiliated with or endorsed by QSC, LLC.