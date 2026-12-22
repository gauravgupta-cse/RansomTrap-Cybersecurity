# RansomTrap Threat Model

## Assets
- Protected user files
- Canary decoy files
- Security event database
- File integrity baselines

## Potential Threats
- Unauthorized file modification
- Ransomware-like activity
- Repeated suspicious file events
- Invalid API requests
- Database failures

## Security Controls
- SHA-256 integrity verification
- Decoy-based activity detection
- SQLite event logging
- API input validation
- Restricted cross-origin access
- Automated regression tests

## Limitations
- This project is a defensive prototype.
- It does not guarantee prevention of real ransomware.
- Testing should remain restricted to designated decoy files.
