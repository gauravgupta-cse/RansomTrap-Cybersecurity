# RansomTrap Architecture

## Application Structure

- RansomTrap/app.py: Flask application and monitoring logic.
- RansomTrap/decoy_traps/: Canary files used for safe simulations.
- RansomTrap/real_user_files/: Sample protected-file directory.
- RansomTrap/ransomtrap.db: SQLite security event database.
- tests/: Automated application tests.

## Processing Flow

1. Application initializes decoy files.
2. SHA-256 hashes establish file integrity baselines.
3. Watchdog monitors filesystem activity.
4. Suspicious changes are recorded as security events.
5. Flask APIs expose dashboard and event information.
6. Reset restores the simulation state.

## Design Goal
Provide a safe, educational ransomware-monitoring prototype.
