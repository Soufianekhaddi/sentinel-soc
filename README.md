# Sentinel SOC

Interface SOC locale construite avec FastAPI, SQLite et JavaScript.

## Fonctionnalités

- Tableau de bord des alertes
- Priorisation locale des événements
- Threat hunting sur les données chargées
- Inventaire des agents
- Règles, décoders et techniques MITRE présentes dans les données
- Investigations
- Topologie réseau
- Authentification locale, sessions serveur et protection CSRF
- Headers de sécurité HTTP

## Exécution locale

```powershell
cd ai-soc-backend
python -m pip install -r requirements.txt
python -m uvicorn main:app --host 127.0.0.1 --port 8000
```

Ouvrir `http://127.0.0.1:8000/login`.

Le dossier `frontend/` est placé à la racine du dépôt, à côté de `ai-soc-backend/`.
Ce frontend est une application HTML/CSS/JavaScript servie directement par FastAPI.

## Sécurité

- Ne jamais committer les fichiers `.env`, bases SQLite, certificats ou jetons.
- Utiliser HTTPS en production.
- Définir `SENTINEL_SECURE_COOKIES=true`.
- Définir `SENTINEL_ALLOWED_HOSTS` avec les domaines autorisés.

The local SQLite databases are runtime data and are intentionally excluded from Git.
