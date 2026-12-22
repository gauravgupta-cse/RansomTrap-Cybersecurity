# RansomTrap Deployment Guide

## Local Setup

1. Clone the repository.
2. Install Python dependencies.
3. Run the Flask application.
4. Open the local application URL in a browser.

## Dependencies

Install using:

pip install -r RansomTrap/requirements.txt

## Testing

Run:

python -m pytest -v

## Production Considerations

- Use a production WSGI server.
- Disable debug mode.
- Restrict network access.
- Use secure configuration.
- Back up the SQLite database.
- Monitor application logs.

## Security Notice

RansomTrap is an educational defensive prototype, not a replacement for endpoint security software.
