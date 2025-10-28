# IoT Security Scanner

Scanner de sécurité pour appareils IoT dans les réseaux d'entreprise

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)
[![Python 3.9+](https://img.shields.io/badge/python-3.9+-blue.svg)](https://www.python.org/downloads/)

## 🎯 Features

- **Découverte automatique d'IoT**: Scan réseau avec Nmap pour identifier les appareils IoT
- **Base de données de vulnérabilités**: Suivi et gestion des vulnérabilités découvertes
- **Enrichissement Shodan**: Intégration API Shodan pour données de vulnérabilités
- **Recommandations de sécurisation**: Génération de rapports avec actions correctives
- **Interface CLI intuitive**: Commandes simples pour les opérations courantes
- **Support Docker**: Déploiement conteneurisé avec docker-compose

## 🚀 Installation

### Prérequis

- Python 3.9+
- Nmap installé sur le système
- Compte Shodan API (optionnel mais recommandé)
- Docker (optionnel, pour déploiement conteneurisé)

### Installation locale

```bash
# Cloner le repository
git clone https://github.com/johannlebel/iot-scanner.git
cd iot-scanner

# Créer un environnement virtuel
python -m venv venv
source venv/bin/activate  # Sur Windows: venv\Scripts\activate

# Installer les dépendances
pip install -r requirements.txt

# Configurer les variables d'environnement
cp .env.example .env
# Éditer .env et ajouter votre clé API Shodan
```

### Installation Docker

```bash
# Cloner le repository
git clone https://github.com/johannlebel/iot-scanner.git
cd iot-scanner

# Configurer les variables d'environnement
cp .env.example .env
# Éditer .env et ajouter votre clé API Shodan

# Construire et lancer les conteneurs
docker-compose up -d
```

## 📖 Usage

### Commandes CLI

#### Scan basique

```bash
# Scan rapide d'un réseau
python src/cli.py scan 192.168.1.0/24 --type quick

# Scan standard avec enrichissement Shodan
python src/cli.py scan 192.168.1.0/24 --enrich

# Scan approfondi avec sauvegarde des résultats
python src/cli.py scan 192.168.1.0/24 --type deep --output results.json
```

#### Génération de rapports

```bash
# Rapport texte
python src/cli.py report

# Rapport JSON
python src/cli.py report --format json --output report.json

# Rapport PDF (à venir)
python src/cli.py report --format pdf --output report.pdf
```

#### Informations système

```bash
# Afficher la configuration
python src/cli.py info

# Nettoyage des données anciennes
python src/cli.py cleanup --days 30
```

### Usage Docker

```bash
# Scan avec Docker
docker run --network=host iot-security-scanner python src/cli.py scan 192.168.1.0/24

# Rapport
docker run iot-security-scanner python src/cli.py report
```

## 🔧 Configuration

### Variables d'environnement

Créer un fichier `.env` basé sur `.env.example`:

```env
# Shodan API Configuration
SHODAN_API_KEY=your_shodan_api_key_here

# Database Configuration
DATABASE_URL=sqlite:///data/iot_scanner.db

# Logging
LOG_LEVEL=INFO
LOG_FILE=logs/iot_scanner.log

# Scanning Configuration
DEFAULT_SCAN_TIMEOUT=300
MAX_CONCURRENT_SCANS=5
```

### Configuration des scans

Fichier `config/scan_config.yml`:

```yaml
scan_defaults:
  ports: "22,23,80,443,1883,5683,8080,8883"
  timeout: 300
  
device_signatures:
  camera:
    ports: [554, 8000, 8080]
    keywords: ["camera", "ipcam", "hikvision"]
```

## 🏗️ Architecture

```
iot-security-scanner/
├── src/
│   ├── scanner/          # Modules de scan réseau
│   │   ├── network_scanner.py
│   │   └── device_fingerprint.py
│   ├── shodan/           # Intégration Shodan API
│   │   └── shodan_client.py
│   ├── database/         # Gestion base de données
│   │   ├── models.py
│   │   └── database.py
│   ├── assessment/       # Moteur d'évaluation sécurité
│   ├── reporting/        # Génération de rapports
│   └── cli.py           # Interface ligne de commande
├── tests/               # Tests unitaires et intégration
├── docs/                # Documentation
├── config/              # Fichiers de configuration
├── examples/            # Scripts d'exemple
└── docker-compose.yml   # Configuration Docker
```

## 🔒 Sécurité

### Bonnes pratiques

1. **Permissions**: Exécuter avec les privilèges minimums nécessaires
2. **Réseau**: Isoler les scans dans un VLAN dédié si possible
3. **Credentials**: Ne jamais committer les clés API dans le code
4. **Logs**: Protéger les fichiers de logs contenant des données sensibles

### Compliance

- Respecte les normes GDPR pour le traitement des données
- Compatible avec les frameworks de sécurité ISO 27001
- Logs d'audit pour traçabilité

## 📊 Types d'appareils détectés

- Caméras IP (Hikvision, Dahua, etc.)
- Smart plugs et interrupteurs
- Thermostats connectés
- Capteurs IoT (température, mouvement, etc.)
- Routeurs et gateways
- Imprimantes réseau
- NAS et serveurs de fichiers
- Haut-parleurs intelligents

## 🧪 Tests

```bash
# Exécuter tous les tests
pytest

# Tests avec couverture
pytest --cov=src --cov-report=html

# Tests spécifiques
pytest tests/test_scanner.py
```

## 📝 Roadmap

- [ ] Support pour plus de protocoles IoT (Zigbee, Z-Wave)
- [ ] Interface web de visualisation
- [ ] Alertes automatiques par email/Slack
- [ ] Intégration avec SIEM
- [ ] Scan programmé (cron-like)
- [ ] Support multi-tenants

## 🤝 Contributing

Les contributions sont les bienvenues! Voir [CONTRIBUTING.md](CONTRIBUTING.md) pour les guidelines.

1. Fork le projet
2. Créer une branche feature (`git checkout -b feature/AmazingFeature`)
3. Commit les changements (`git commit -m 'Add AmazingFeature'`)
4. Push vers la branche (`git push origin feature/AmazingFeature`)
5. Ouvrir une Pull Request

## 📄 License

Ce projet est sous licence MIT. Voir [LICENSE](LICENSE) pour plus de détails.

## 👤 Auteur

**Johann Lebel**

- GitHub: [@johannlebel](https://github.com/johannlebel)
- Project Link: [https://github.com/johannlebel/iot-scanner](https://github.com/johannlebel/iot-scanner)

## 🙏 Remerciements

- [Nmap](https://nmap.org/) pour le moteur de scan réseau
- [Shodan](https://www.shodan.io/) pour l'API de données de vulnérabilités
- Communauté open-source Python

## ⚠️ Disclaimer

Cet outil est fourni à des fins éducatives et de sécurité défensive uniquement. Assurez-vous d'avoir l'autorisation appropriée avant de scanner tout réseau qui ne vous appartient pas.
