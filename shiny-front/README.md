# Sentinel SOC — Frontend R Shiny

Ce frontend utilise R Shiny pour l'interface. Les données sont obtenues depuis le backend FastAPI;
FastAPI lit SQLite. Shiny ne lit pas directement la base.

## Démarrage

Depuis `ai-soc-backend`, démarrer FastAPI :

```powershell
python -m uvicorn main:app --host 127.0.0.1 --port 8000
```

Depuis `shiny-front`, démarrer Shiny :

```powershell
Rscript -e "shiny::runApp('.', host='127.0.0.1', port=3838)"
```

Ouvrir `http://127.0.0.1:3838`.

L'URL FastAPI peut être modifiée avec `SENTINEL_API_URL`, par exemple :

```powershell
$env:SENTINEL_API_URL="http://127.0.0.1:8000"
```

Packages requis : `shiny`, `bslib`, `httr`, `jsonlite`.
