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

## Frontend R Shiny

Un frontend R Shiny alternatif est disponible dans `shiny-front/`. Il appelle les endpoints FastAPI
et ne lit pas directement SQLite.

```powershell
cd shiny-front
Rscript run_shiny.R
```

L'application est disponible sur `http://127.0.0.1:3838` lorsque FastAPI tourne sur le port 8000.

## Sécurité

- Ne jamais committer les fichiers `.env`, bases SQLite, certificats ou jetons.
- Utiliser HTTPS en production.
- Définir `SENTINEL_SECURE_COOKIES=true`.
- Définir `SENTINEL_ALLOWED_HOSTS` avec les domaines autorisés.

The local SQLite databases are runtime data and are intentionally excluded from Git.
