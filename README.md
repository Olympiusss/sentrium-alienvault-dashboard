# Sentrium AlienVault Dashboard

## Deployment Files
- `main.py` — FastAPI backend
- `static/` — Frontend (HTML/CSS/JS)
- `Procfile` — Cloud deployment start command
- `requirements.txt` — Python dependencies

## Environment Variables
Set these in your cloud platform dashboard:
```
ALIENVAULT_URL=https://your-instance.alienvault.cloud/
ALIENVAULT_CLIENT_ID=your_client_id
ALIENVAULT_CLIENT_SECRET=your_client_secret
TOTP_SECRET=your_totp_secret
```
