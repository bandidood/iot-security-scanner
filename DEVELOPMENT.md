# IoT Security Scanner - Guide de Développement

## État du Projet

### ✅ Modules Complétés

#### 1. Scanner Module (`src/scanner/`)
- ✅ `network_scanner.py` - Scan réseau Nmap avec détection IoT
- ✅ `device_fingerprint.py` - Classification des appareils IoT
- ✅ Support des scans quick, standard et deep
- ✅ Identification automatique des types d'appareils

#### 2. Security Assessment (`src/assessment/`)
- ✅ `security_assessor.py` - Évaluation complète des risques de sécurité
- ✅ Détection des ports à haut risque
- ✅ Analyse des protocoles non chiffrés
- ✅ Évaluation des vulnérabilités CVE
- ✅ Génération de recommandations de sécurité
- ✅ Calcul des scores de risque (LOW, MEDIUM, HIGH, CRITICAL)

#### 3. Reporting Module (`src/reporting/`)
- ✅ `report_generator.py` - Générateur de rapports multi-formats
- ✅ Rapports texte avec formatage complet
- ✅ Rapports JSON structurés
- ✅ Rapports HTML avec CSS intégré et visualisation
- ✅ Sections: Résumé exécutif, Inventaire, Findings, Recommandations

#### 4. Database Layer (`src/database/`)
- ✅ `models.py` - Modèles SQLAlchemy (Device, Vulnerability, Scan, ScanResult)
- ✅ `database.py` - Interface CRUD pour la base de données
- ✅ Support SQLite et PostgreSQL

#### 5. CLI Interface (`src/cli.py`)
- ✅ Commande `scan` - Scan réseau avec assessment automatique
- ✅ Commande `report` - Génération de rapports (text, json, html)
- ✅ Commande `assess` - Évaluation de sécurité standalone
- ✅ Commande `cleanup` - Nettoyage des données anciennes
- ✅ Commande `info` - Affichage de la configuration

#### 6. Tests (`tests/`)
- ✅ `test_security_assessor.py` - Tests unitaires complets pour l'assessor
- ✅ `test_report_generator.py` - Tests pour tous les formats de rapport
- ✅ Fixtures et edge cases couverts

## Installation et Configuration

### Prérequis
```bash
# Système
- Python 3.9+
- Nmap (apt-get install nmap / brew install nmap / choco install nmap)

# Python packages
pip install -r requirements.txt
```

### Configuration Environnement
```bash
# Copier le fichier d'exemple
cp .env.example .env

# Éditer avec vos clés API
nano .env
```

Variables importantes:
```env
SHODAN_API_KEY=your_key_here
DATABASE_URL=sqlite:///data/iot_scanner.db
LOG_LEVEL=INFO
```

### Initialisation Base de Données
```bash
# Créer les répertoires
mkdir -p data logs reports

# Initialiser la base de données
python -c "from src.database.database import Database; db = Database(); db.init_db()"
```

## Utilisation

### 1. Scanner un Réseau

```bash
# Scan rapide
python src/cli.py scan 192.168.1.0/24 --type quick

# Scan standard avec assessment
python src/cli.py scan 192.168.1.0/24

# Scan approfondi avec enrichissement Shodan
python src/cli.py scan 192.168.1.0/24 --type deep --enrich

# Sauvegarder les résultats
python src/cli.py scan 192.168.1.0/24 --output results.json
```

### 2. Générer des Rapports

```bash
# Rapport texte (console)
python src/cli.py report

# Rapport HTML
python src/cli.py report --format html --output security_report.html

# Rapport JSON
python src/cli.py report --format json --output report.json

# Sans assessment (plus rapide)
python src/cli.py report --no-assess
```

### 3. Évaluation de Sécurité

```bash
# Évaluer tous les appareils
python src/cli.py assess

# Évaluer un scan spécifique
python src/cli.py assess 123
```

### 4. Maintenance

```bash
# Nettoyer les données de plus de 30 jours
python src/cli.py cleanup

# Nettoyer avec période personnalisée
python src/cli.py cleanup --days 90

# Sans confirmation
python src/cli.py cleanup --no-confirm
```

### 5. Informations Système

```bash
python src/cli.py info
```

## Tests

### Exécuter les Tests

```bash
# Tous les tests
pytest

# Tests unitaires uniquement
pytest -m unit

# Tests avec couverture
pytest --cov=src --cov-report=html

# Tests spécifiques
pytest tests/test_security_assessor.py
pytest tests/test_report_generator.py
```

### Structure des Tests

```
tests/
├── test_security_assessor.py  # Tests pour l'évaluation de sécurité
├── test_report_generator.py   # Tests pour la génération de rapports
├── test_scanner.py            # Tests pour le scanner réseau
└── conftest.py                # Fixtures partagées
```

## Architecture

### Flux de Données

```
1. Scan Network
   ↓
2. Device Discovery (NetworkScanner)
   ↓
3. Shodan Enrichment (optional)
   ↓
4. Security Assessment (SecurityAssessor)
   ↓
5. Database Storage
   ↓
6. Report Generation (ReportGenerator)
```

### Modules Principaux

#### SecurityAssessor
- Analyse ports à risque (Telnet, FTP, SMB, etc.)
- Vérifie les protocoles non chiffrés (MQTT, CoAP, HTTP)
- Évalue les vulnérabilités CVE avec scores CVSS
- Détecte les configurations par défaut
- Génère des recommandations hiérarchisées

#### ReportGenerator
- Format texte: Rapport console-friendly
- Format JSON: Données structurées pour intégration
- Format HTML: Rapport visuel avec CSS moderne
- Sections modulaires et personnalisables

#### NetworkScanner
- Utilise python-nmap pour les scans
- Identifie automatiquement les types d'appareils IoT
- Supporte 3 profils de scan (quick/standard/deep)
- Détection OS et services

## Développement

### Ajouter un Nouveau Type d'Appareil

1. Mettre à jour `config/scan_config.yml`:
```yaml
device_signatures:
  new_device:
    ports: [9000, 9001]
    keywords: ["device_name", "manufacturer"]
    confidence_base: 80
```

2. Optionnel: Ajouter logique dans `device_fingerprint.py`

### Ajouter une Règle de Sécurité

Éditer `src/assessment/security_assessor.py`:

```python
# Ajouter dans HIGH_RISK_PORTS ou MEDIUM_RISK_PORTS
HIGH_RISK_PORTS = {
    12345: "New Risky Service",
    # ...
}

# Ou modifier _assess_ports(), _assess_protocols(), etc.
```

### Créer un Nouveau Format de Rapport

Éditer `src/reporting/report_generator.py`:

```python
def generate_xml_report(self, devices, assessments, output_file=None):
    # Implémentation
    pass
```

Puis ajouter dans CLI:
```python
elif format == "xml":
    generator.generate_xml_report(...)
```

## Qualité du Code

### Linting et Formatting

```bash
# Formatter le code
black src/ tests/

# Linter
flake8 src/ tests/
pylint src/

# Type checking
mypy src/
```

### Standards

- Docstrings pour toutes les fonctions/classes
- Type hints pour les paramètres et retours
- Tests pour toute nouvelle fonctionnalité
- Logging avec loguru
- Gestion d'erreurs appropriée

## Roadmap Future

### Fonctionnalités à Implémenter

- [ ] Support PDF pour les rapports (via reportlab)
- [ ] Intégration avec plus de sources de vulnérabilités (NVD, CVE)
- [ ] Interface web (Dashboard Flask/FastAPI)
- [ ] Scans programmés (cron-like scheduling)
- [ ] Alertes par email/Slack
- [ ] Support pour plus de protocoles IoT (Zigbee, Z-Wave)
- [ ] Intégration SIEM
- [ ] API REST pour intégration externe
- [ ] Support multi-tenants
- [ ] Graphiques et visualisations avancées

### Améliorations Techniques

- [ ] Cache pour les résultats Shodan
- [ ] Pool de connexions pour scans parallèles
- [ ] Rate limiting automatique pour Shodan API
- [ ] Migration Alembic pour la base de données
- [ ] Docker Compose pour déploiement complet
- [ ] CI/CD avec GitHub Actions
- [ ] Documentation Sphinx

## Dépannage

### Problèmes Courants

**Nmap non trouvé**
```bash
# Vérifier l'installation
nmap --version

# Installer si nécessaire
sudo apt-get install nmap  # Debian/Ubuntu
brew install nmap           # macOS
```

**Erreur Shodan API**
- Vérifier la clé API dans .env
- Vérifier les crédits disponibles: `python src/cli.py info`

**Base de données verrouillée (SQLite)**
- Fermer toutes les connexions actives
- Supprimer le fichier .lock si présent

**Permissions Nmap (OS detection)**
```bash
# Exécuter avec sudo pour -O flag
sudo python src/cli.py scan ...
```

## Contributing

1. Fork le projet
2. Créer une branche feature (`git checkout -b feature/AmazingFeature`)
3. Commit les changements (`git commit -m 'Add AmazingFeature'`)
4. Push vers la branche (`git push origin feature/AmazingFeature`)
5. Ouvrir une Pull Request

### Guidelines

- Suivre PEP 8
- Ajouter des tests pour toute nouvelle fonctionnalité
- Mettre à jour la documentation
- Vérifier que tous les tests passent

## License

MIT License - Voir LICENSE file

## Support

- 📧 Email: [votre email]
- 🐛 Issues: https://github.com/johannlebel/iot-scanner/issues
- 📖 Docs: https://github.com/johannlebel/iot-scanner/wiki
