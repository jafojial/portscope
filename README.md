# PortScope — Analyseur de ports réseau

Application full-stack d'analyse de l'état des ports d'une machine/serveur, avec identification
des processus associés et évaluation des risques de sécurité.

---

## Stack technique

| Couche    | Technologie                              |
|-----------|------------------------------------------|
| Backend   | FastAPI · python-nmap · psutil · Uvicorn |
| Frontend  | React 18 · TypeScript · Vite · Tailwind  |
| Scan      | nmap (SYN/TCP connect) + asyncio fallback|
| Rapport   | Export CSV (client & serveur)            |
| Docker    | docker-compose (backend + frontend nginx)|

---

## Prérequis système

- **Python 3.11+** (backend)
- **Node.js 20+** (frontend)
- **nmap** installé sur la machine hôte :
  ```bash
  # Debian / Ubuntu
  sudo apt install nmap

  # macOS
  brew install nmap

  # Windows
  # Télécharger depuis https://nmap.org/download.html
  ```
- **Privilèges root/admin** pour le scan SYN (`nmap -sS`).
  Sans root, le fallback TCP connect est utilisé automatiquement.

---

## Démarrage rapide

### 1. Backend

```bash
cd backend

# Créer et activer l'environnement virtuel
python -m venv .venv
source .venv/bin/activate        # Windows : .venv\Scripts\activate

# Installer les dépendances
pip install -r requirements.txt

# Lancer le serveur (root recommandé pour le scan SYN)
sudo uvicorn main:app --host 0.0.0.0 --port 8000 --reload
```

L'API est disponible sur http://localhost:8000  
Documentation interactive : http://localhost:8000/docs

### 2. Frontend

```bash
cd frontend

# Installer les dépendances
npm install

# Copier la config d'environnement
cp .env.example .env

# Démarrer le serveur de développement
npm run dev
```

L'interface est disponible sur http://localhost:5173

---

## Démarrage avec Docker

```bash
# Depuis la racine du projet
docker-compose up --build
```

- Frontend : http://localhost:5173
- API docs : http://localhost:8000/docs

> **Note** : Le scan de ports avec nmap nécessite `network_mode: host` et les
> capabilities `NET_ADMIN` + `NET_RAW` sur Linux. Sur macOS/Windows Docker Desktop,
> le fallback TCP connect est utilisé.

---

## Routes API

| Méthode | Route                  | Description                                  |
|---------|------------------------|----------------------------------------------|
| POST    | `/api/scan`            | Lance un scan (payload JSON)                 |
| GET     | `/api/scan/local`      | Scan rapide de la machine locale             |
| GET     | `/api/processes`       | Processus en écoute sur tous les ports       |
| GET     | `/api/system`          | Informations système (hostname, interfaces…) |
| GET     | `/api/report/csv`      | Téléchargement du rapport CSV                |
| GET     | `/api/profiles`        | Liste des profils de scan disponibles        |

### Exemple de payload `/api/scan`

```json
{
  "target":  "192.168.1.1",
  "profile": "common",
  "timeout": 5
}
```

### Profils disponibles

| Profil   | Ports scannés                                      |
|----------|----------------------------------------------------|
| `common` | 14 ports les plus courants (SSH, HTTP, BD…)        |
| `web`    | 80, 443, 8080, 8443, 3000                          |
| `db`     | MySQL, PostgreSQL, MongoDB, Redis, Elasticsearch… |
| `tcp`    | TCP 1–1024 (ports privilégiés)                     |
| `full`   | Tous les ports référencés en base (24 ports)       |

---

## Structure du projet

```
portscope/
├── backend/
│   ├── main.py            # Application FastAPI principale
│   ├── requirements.txt   # Dépendances Python
│   └── Dockerfile
├── frontend/
│   ├── src/
│   │   ├── App.tsx              # Composant racine
│   │   ├── components/
│   │   │   ├── Badges.tsx       # StateBadge, RiskBadge
│   │   │   ├── MetricCard.tsx   # Cartes de métriques
│   │   │   ├── PortDetail.tsx   # Panneau de détail
│   │   │   └── PortTable.tsx    # Tableau des résultats
│   │   ├── hooks/
│   │   │   └── useScan.ts       # Hook React pour le scan
│   │   ├── types/
│   │   │   └── index.ts         # Types TypeScript partagés
│   │   └── utils/
│   │       ├── api.ts           # Client API
│   │       └── csv.ts           # Export CSV côté client
│   ├── package.json
│   ├── vite.config.ts
│   ├── tailwind.config.js
│   └── Dockerfile
└── docker-compose.yml
```

---

## Niveaux de risque

| Niveau      | Ports concernés                                            |
|-------------|------------------------------------------------------------|
| 🔴 Élevé    | FTP, Telnet, SMB, RDP, MySQL, Redis, MongoDB, VNC, RPC…   |
| 🟡 Moyen    | SMTP, POP3, NFS, PostgreSQL, Dev servers…                 |
| 🟢 Faible   | HTTP, HTTPS, IMAP, HTTP-Alt, HTTPS-Alt                    |
| 🔵 Informatif | SSH, DNS                                                |

---

## Sécurité et avertissements légaux

> ⚠️ **Utilisation autorisée uniquement** : ne scanner que des machines dont vous
> êtes propriétaire ou pour lesquelles vous avez une autorisation explicite.
> Le scan de ports non autorisé est illégal dans de nombreux pays.

---

## Licence

MIT — usage libre avec attribution.
