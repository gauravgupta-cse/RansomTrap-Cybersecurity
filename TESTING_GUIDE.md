# RansomTrap Testing Guide

## Prerequisites
- Python 3.10 or later
- Project dependencies from requirements.txt

## Install Dependencies
pip install -r RansomTrap/requirements.txt

## Run Tests
python -m pytest -v

## Test Coverage
- Home and health endpoints
- SHA-256 integrity detection
- Decoy file protection
- Duplicate event suppression
- API query validation
- Database failure handling
- Error response sanitization
- Cross-origin header restrictions

## Safety
Run simulations only against designated decoy files.
Never use real personal files for attack simulation.
