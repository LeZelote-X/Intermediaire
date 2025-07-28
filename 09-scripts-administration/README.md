# ⚙️ Scripts d'Administration Système - Projet 09

## 📋 Description

Suite complète d'outils d'administration système automatisés pour la surveillance, la sauvegarde, le nettoyage et le reporting de systèmes Linux/Unix. Cette solution offre une approche unifiée et configurable pour les tâches d'administration système courantes.

## 🎯 Objectifs du Projet

- **Automatisation** : Automatiser les tâches d'administration système répétitives
- **Surveillance** : Monitoring continu des ressources système avec alertes
- **Sauvegarde** : Système de sauvegarde automatique avec compression et vérification
- **Nettoyage** : Nettoyage intelligent des fichiers temporaires et logs
- **Reporting** : Génération de rapports détaillés avec envoi par email
- **Planification** : Exécution automatique des tâches via cron ou scheduler intégré

## 🚀 Fonctionnalités Principales

### 📊 Monitoring Système
- **Surveillance des ressources** : CPU, mémoire, disque, réseau
- **Collecte de métriques** : Stockage historique dans base SQLite
- **Système d'alertes** : Seuils configurables avec notifications
- **Monitoring continu** : Surveillance en temps réel avec intervalles personnalisables
- **Détection des anomalies** : Identification automatique des problèmes

### 💾 Gestion des Sauvegardes
- **Sauvegarde automatique** : Archivage compressé avec tar.gz
- **Sauvegarde incrémentale** : Support de multiples sources
- **Vérification d'intégrité** : Checksum MD5 et validation des archives
- **Gestion de la rétention** : Nettoyage automatique des anciennes sauvegardes
- **Exclusion intelligente** : Filtrage des fichiers non-critiques

### 🧹 Nettoyage Système
- **Nettoyage des temporaires** : Suppression des fichiers /tmp anciens
- **Gestion des logs** : Rotation et suppression des logs obsolètes
- **Cache des packages** : Nettoyage apt/yum/dnf/pacman automatique
- **Nettoyage personnalisé** : Configuration flexible des répertoires
- **Rapports de nettoyage** : Statistiques détaillées de l'espace libéré

### 📈 Génération de Rapports
- **Rapports système** : Analyse des performances et utilisation
- **Historique des métriques** : Tendances et statistiques
- **Rapports par email** : Envoi automatique au format HTML
- **Alertes consolidées** : Résumé des événements critiques
- **Exportation** : Formats JSON et HTML

### ⏰ Planification et Automatisation
- **Scheduler intégré** : Planification interne avec Python schedule
- **Support cron** : Génération automatique de tâches cron
- **Exécution en daemon** : Mode service pour surveillance continue
- **Gestion des tâches** : Configuration flexible des intervalles

## 📦 Installation

### Prérequis
```bash
Python 3.8+
SQLite3 (inclus dans Python)
Permissions administrateur pour certaines opérations
```

### Installation des Dépendances
```bash
cd 09-scripts-administration
pip install -r requirements.txt
```

### Configuration des Permissions
```bash
# Rendre le script exécutable
chmod +x sysadmin.py

# Pour les opérations système avancées (optionnel)
sudo chown root:root sysadmin.py
sudo chmod 4755 sysadmin.py  # SUID (à utiliser avec précaution)
```

## ⚙️ Configuration

### Fichier de Configuration
Le fichier `sysadmin.conf` contient toutes les options configurables :

```ini
[BACKUP]
source_dirs = /home,/etc,/var/log
destination = /backup
compression = gzip
retention_days = 30
exclude_patterns = *.tmp,*.cache,__pycache__

[MONITORING]
cpu_threshold = 80
memory_threshold = 85
disk_threshold = 90
check_interval = 300

[CLEANUP]
temp_dirs = /tmp,/var/tmp
log_retention_days = 7
package_cache_cleanup = true

[REPORTING]
email_enabled = false
smtp_server = localhost
email_from = sysadmin@localhost
email_to = admin@localhost
```

### Variables d'Environnement (Optionnelles)
```bash
export SYSADMIN_CONFIG=/path/to/custom/config.conf
export SYSADMIN_LOG_LEVEL=DEBUG
export SYSADMIN_DB_PATH=/var/lib/sysadmin/sysadmin.db
```

## 🏃‍♂️ Utilisation

### Interface en Ligne de Commande

#### Monitoring Système

```bash
# Collecte unique des métriques
python sysadmin.py monitor --once

# Monitoring continu (toutes les 5 minutes)
python sysadmin.py monitor --continuous --interval 300

# Exemple de sortie
{
  "timestamp": "2025-07-28T15:00:00",
  "hostname": "server01",
  "cpu_percent": 45.2,
  "memory_percent": 67.8,
  "disk_usage": {
    "/": {"percent": 78.5, "free": 50000000000},
    "/home": {"percent": 45.2, "free": 120000000000}
  },
  "processes_count": 127,
  "uptime": "15 days, 3:24:15"
}
```

#### Gestion des Sauvegardes

```bash
# Créer une sauvegarde avec configuration par défaut
python sysadmin.py backup --create

# Sauvegarde personnalisée
python sysadmin.py backup --create --sources "/home,/etc" --destination "/backup"

# Vérifier l'intégrité d'une sauvegarde
python sysadmin.py backup --verify /backup/backup_20250728_150000.tar.gz

# Nettoyer les anciennes sauvegardes
python sysadmin.py backup --cleanup

# Exemple de sortie
{
  "backup_id": "backup_20250728_150000",
  "timestamp": "2025-07-28T15:00:00",
  "source_path": "/home,/etc",
  "destination_path": "/backup/backup_20250728_150000.tar.gz",
  "backup_size": 2147483648,
  "compression_ratio": 65.4,
  "duration": 125.6,
  "files_count": 45789,
  "success": true,
  "checksum": "a1b2c3d4e5f6..."
}
```

#### Nettoyage Système

```bash
# Nettoyage des fichiers temporaires
python sysadmin.py cleanup --temp

# Nettoyage des logs anciens
python sysadmin.py cleanup --logs

# Nettoyage du cache des packages
python sysadmin.py cleanup --packages

# Nettoyage complet
python sysadmin.py cleanup --full

# Exemple de sortie
{
  "temp_cleanup": {
    "directories_cleaned": 3,
    "files_deleted": 1247,
    "space_freed": 524288000,
    "space_freed_formatted": "500.0 MB"
  },
  "log_cleanup": {
    "files_deleted": 89,
    "space_freed": 104857600,
    "space_freed_formatted": "100.0 MB"
  },
  "summary": {
    "total_files_deleted": 1336,
    "total_space_freed": 629145600,
    "total_space_freed_formatted": "600.0 MB"
  }
}
```

#### Génération de Rapports

```bash
# Générer un rapport système (24h par défaut)
python sysadmin.py report --generate

# Rapport pour une période spécifique
python sysadmin.py report --generate --hours 72

# Envoyer le rapport par email
python sysadmin.py report --email

# Exemple de sortie
{
  "generation_time": "2025-07-28T15:00:00",
  "period_hours": 24,
  "hostname": "server01",
  "metrics_count": 288,
  "cpu_stats": {
    "min": 12.3,
    "max": 89.7,
    "avg": 45.6,
    "current": 42.1
  },
  "memory_stats": {
    "min": 45.2,
    "max": 87.3,
    "avg": 65.8,
    "current": 67.8
  },
  "alerts_summary": {
    "total_alerts": 3,
    "by_level": {"WARNING": 2, "CRITICAL": 1}
  }
}
```

#### Informations Système

```bash
# Informations système résumées
python sysadmin.py info

# Informations détaillées
python sysadmin.py info --detailed

# Exemple de sortie résumée
🖥️  Système: server01
💻 CPU: 42.1%
🧠 Mémoire: 67.8% (2048MB libre)
⏰ Uptime: 15 days, 3:24:15
🔄 Processus: 127
💾 /: 78.5% utilisé
💾 /home: 45.2% utilisé
```

### Planification Automatique

#### Configuration Cron

```bash
# Générer les tâches cron recommandées
python sysadmin.py schedule --setup

# Installer les tâches cron
crontab sysadmin.cron
```

#### Scheduler Intégré

```bash
# Lancer le daemon de planification
python sysadmin.py schedule --daemon

# Tâches automatiques configurées :
# - Monitoring : toutes les 5 minutes
# - Sauvegarde : tous les jours à 2h
# - Nettoyage : tous les dimanches à 3h  
# - Rapport : tous les jours à 8h
```

### Mode Service/Daemon

```bash
# Créer un service systemd (Linux)
sudo tee /etc/systemd/system/sysadmin.service > /dev/null <<EOF
[Unit]
Description=System Administration Daemon
After=network.target

[Service]
Type=simple
User=root
WorkingDirectory=/path/to/09-scripts-administration
ExecStart=/usr/bin/python3 /path/to/sysadmin.py schedule --daemon
Restart=always
RestartSec=10

[Install]
WantedBy=multi-user.target
EOF

# Activer et démarrer le service
sudo systemctl enable sysadmin.service
sudo systemctl start sysadmin.service
sudo systemctl status sysadmin.service
```

## 📊 Base de Données et Stockage

### Structure de la Base de Données

Le système utilise SQLite pour stocker :

```sql
-- Métriques système
CREATE TABLE system_metrics (
    id INTEGER PRIMARY KEY,
    timestamp TEXT NOT NULL,
    hostname TEXT NOT NULL,
    cpu_percent REAL,
    memory_percent REAL,
    disk_usage TEXT,  -- JSON
    network_stats TEXT,  -- JSON
    processes_count INTEGER,
    uptime TEXT
);

-- Informations de sauvegarde
CREATE TABLE backups (
    id INTEGER PRIMARY KEY,
    backup_id TEXT UNIQUE,
    timestamp TEXT NOT NULL,
    source_path TEXT,
    destination_path TEXT,
    backup_size INTEGER,
    success BOOLEAN,
    checksum TEXT
);

-- Journal des événements
CREATE TABLE system_events (
    id INTEGER PRIMARY KEY,
    timestamp TEXT NOT NULL,
    event_type TEXT,
    event_level TEXT,
    message TEXT,
    details TEXT
);
```

### Requêtes Utiles

```bash
# Afficher les métriques récentes
sqlite3 sysadmin.db "SELECT timestamp, cpu_percent, memory_percent FROM system_metrics ORDER BY timestamp DESC LIMIT 10;"

# Statistiques des sauvegardes
sqlite3 sysadmin.db "SELECT COUNT(*) as total, SUM(backup_size) as total_size FROM backups WHERE success = 1;"

# Alertes récentes
sqlite3 sysadmin.db "SELECT timestamp, message FROM system_events WHERE event_type = 'ALERT' ORDER BY timestamp DESC LIMIT 20;"
```

## 🔧 Exemples d'Utilisation Avancée

### Monitoring Personnalisé

```python
#!/usr/bin/env python3
from sysadmin import SystemMonitor, ConfigManager, DatabaseManager

# Configuration personnalisée
config = ConfigManager('custom.conf')
db = DatabaseManager('custom.db')
monitor = SystemMonitor(config, db)

# Collecte personnalisée
info = monitor.get_system_info()
alerts = monitor.check_thresholds(info)

print(f"CPU: {info.cpu_percent}%")
print(f"Mémoire: {info.memory_percent}%")

if alerts:
    print("🚨 Alertes:")
    for alert in alerts:
        print(f"  - {alert}")
```

### Sauvegarde Sélective

```bash
# Sauvegarde des configurations système uniquement
python sysadmin.py backup --create --sources "/etc,/usr/local/etc" --destination "/backup/config"

# Sauvegarde des données utilisateur
python sysadmin.py backup --create --sources "/home" --destination "/backup/users"

# Sauvegarde avec exclusions spécifiques
# Modifier sysadmin.conf pour personnaliser exclude_patterns
```

### Rapports Personnalisés

```python
#!/usr/bin/env python3
from sysadmin import ReportGenerator, ConfigManager, DatabaseManager

config = ConfigManager()
db = DatabaseManager()
reporter = ReportGenerator(config, db)

# Rapport personnalisé pour la semaine
weekly_report = reporter.generate_system_report(hours=168)

# Sauvegarder en fichier
import json
with open('weekly_report.json', 'w') as f:
    json.dump(weekly_report, f, indent=2, default=str)
```

### Intégration avec Monitoring Externe

```bash
# Export des métriques pour Prometheus
python sysadmin.py monitor --once | jq '.cpu_percent' > /var/lib/node_exporter/textfile_collector/cpu_percent.prom

# Intégration avec Zabbix
HOSTNAME=$(hostname)
CPU_PERCENT=$(python sysadmin.py monitor --once | jq '.cpu_percent')
zabbix_sender -z zabbix.server.com -s "$HOSTNAME" -k "cpu.percent" -o "$CPU_PERCENT"
```

## 🛠️ Configuration Avancée

### Alertes Personnalisées

```ini
[MONITORING]
# Seuils multiples
cpu_warning_threshold = 70
cpu_critical_threshold = 90
memory_warning_threshold = 80
memory_critical_threshold = 95

# Alertes spécifiques par montage
disk_thresholds = /:85,/home:90,/var:80

# Surveillance des services
monitored_services = nginx,apache2,mysql,postgresql
```

### Configuration Email Avancée

```ini
[REPORTING]
email_enabled = true
smtp_server = smtp.gmail.com
smtp_port = 587
smtp_use_tls = true
smtp_username = your_email@gmail.com
smtp_password = your_app_password

# Destinataires multiples
email_to = admin@company.com,ops@company.com,alerts@company.com

# Templates personnalisés
email_template_path = /etc/sysadmin/email_template.html
include_charts = true
```

### Sécurisation

```bash
# Chiffrement de la configuration sensible
gpg --symmetric --cipher-algo AES256 sysadmin.conf
mv sysadmin.conf.gpg /etc/sysadmin/

# Script de déchiffrement
#!/bin/bash
gpg --decrypt /etc/sysadmin/sysadmin.conf.gpg > /tmp/sysadmin.conf
python sysadmin.py --config /tmp/sysadmin.conf "$@"
rm /tmp/sysadmin.conf
```

## 🧪 Tests et Validation

### Tests Unitaires

```bash
# Lancer tous les tests
python -m pytest test_sysadmin.py -v

# Tests avec couverture
python -m pytest test_sysadmin.py --cov=sysadmin --cov-report=html

# Tests spécifiques
python -m pytest test_sysadmin.py::TestSystemMonitor -v
```

### Tests d'Intégration

```bash
# Test complet du workflow
python test_integration.py

# Test de performance
python test_performance.py --iterations 100
```

### Validation Manuelle

```bash
# Test de sauvegarde
python sysadmin.py backup --create --sources "/tmp/test_data"
python sysadmin.py backup --verify /backup/backup_*.tar.gz

# Test de monitoring
python sysadmin.py monitor --once
python sysadmin.py monitor --continuous --interval 10  # Ctrl+C après quelques cycles

# Test de nettoyage (en mode dry-run)
python sysadmin.py cleanup --temp --dry-run

# Test de rapport
python sysadmin.py report --generate --hours 1
```

## 📈 Performance et Optimisation

### Métriques de Performance

- **Collecte des métriques** : < 2 secondes
- **Sauvegarde** : ~50MB/s avec compression gzip
- **Nettoyage** : ~1000 fichiers/s
- **Génération de rapport** : < 5 secondes pour 24h de données

### Optimisations

```ini
[ADVANCED]
# Parallélisation
max_threads = 4

# Cache des métriques
cache_metrics = true
cache_duration = 60

# Compression optimisée
compression_level = 6
compression_threads = 2

# Base de données
db_journal_mode = WAL
db_synchronous = NORMAL
```

### Monitoring des Ressources

```bash
# Surveiller l'utilisation du script
python -c "
import psutil, time
p = psutil.Popen(['python', 'sysadmin.py', 'monitor', '--continuous'])
while p.is_running():
    print(f'CPU: {p.cpu_percent():.1f}%, Mém: {p.memory_info().rss/1024/1024:.1f}MB')
    time.sleep(5)
"
```

## 🚨 Troubleshooting

### Problèmes Courants

#### Permissions Insuffisantes
```bash
# Erreur: Permission denied
Solution: Exécuter avec sudo ou ajuster les permissions
sudo python sysadmin.py monitor --once
```

#### Base de Données Verrouillée
```bash
# Erreur: database is locked
Solution: Arrêter les autres instances et nettoyer
pkill -f sysadmin.py
rm sysadmin.db-wal sysadmin.db-shm  # Fichiers de verrouillage
```

#### Espace Disque Insuffisant
```bash
# Erreur: No space left on device
Solution: Nettoyer avant sauvegarde
python sysadmin.py cleanup --full
df -h  # Vérifier l'espace disponible
```

#### Problèmes SMTP
```bash
# Erreur: Connection refused
Solution: Vérifier la configuration email
telnet smtp.server.com 587
# Tester les paramètres manuellement
```

### Debug et Logging

```bash
# Mode debug complet
SYSADMIN_LOG_LEVEL=DEBUG python sysadmin.py monitor --once

# Logs détaillés
tail -f sysadmin.log | grep ERROR
tail -f sysadmin.log | grep -E "(ALERT|CRITICAL)"

# Analyse des performances
python -m cProfile -o profile.stats sysadmin.py backup --create
python -c "import pstats; pstats.Stats('profile.stats').sort_stats('time').print_stats(10)"
```

### Récupération d'Erreurs

```bash
# Récupération de sauvegarde corrompue
python sysadmin.py backup --verify /backup/backup_corrupted.tar.gz
# Si échec, utiliser une sauvegarde précédente

# Récupération de base de données
sqlite3 sysadmin.db ".dump" > backup.sql
rm sysadmin.db
sqlite3 sysadmin.db ".read backup.sql"

# Reset complet de configuration
rm sysadmin.conf
python sysadmin.py info  # Régénère la configuration par défaut
```

## 🔐 Sécurité

### Bonnes Pratiques

1. **Permissions** : Exécuter avec les privilèges minimaux nécessaires
2. **Configuration** : Protéger le fichier de configuration (chmod 600)
3. **Logs** : Surveiller les logs pour les activités suspectes
4. **Sauvegarde** : Chiffrer les sauvegardes sensibles
5. **Réseau** : Utiliser TLS/SSL pour les communications email

### Audit et Compliance

```bash
# Vérification des permissions
python sysadmin.py audit --permissions

# Vérification de l'intégrité
python sysadmin.py audit --integrity

# Rapport de conformité
python sysadmin.py audit --compliance --standard ISO27001
```

## 📚 Intégrations

### Intégration avec d'autres Outils

#### Nagios/Icinga
```bash
# Plugin Nagios
#!/bin/bash
RESULT=$(python sysadmin.py monitor --once | jq '.cpu_percent')
if (( $(echo "$RESULT > 90" | bc -l) )); then
    echo "CRITICAL - CPU at ${RESULT}%"
    exit 2
elif (( $(echo "$RESULT > 80" | bc -l) )); then
    echo "WARNING - CPU at ${RESULT}%"
    exit 1
else
    echo "OK - CPU at ${RESULT}%"
    exit 0
fi
```

#### Elasticsearch/Logstash
```bash
# Export vers Elasticsearch
python sysadmin.py monitor --once | \
  jq '. + {"@timestamp": now | todate}' | \
  curl -X POST "elasticsearch:9200/sysadmin/_doc" -H "Content-Type: application/json" -d @-
```

#### Grafana Dashboard
```json
{
  "dashboard": {
    "title": "System Administration",
    "panels": [
      {
        "title": "CPU Usage",
        "type": "graph",
        "targets": [
          {
            "rawSql": "SELECT timestamp, cpu_percent FROM system_metrics ORDER BY timestamp"
          }
        ]
      }
    ]
  }
}
```

## 🚀 Roadmap et Améliorations

### Version 1.1 (Prévue)
- [ ] Interface web de monitoring
- [ ] Support des conteneurs Docker
- [ ] Intégration Kubernetes
- [ ] Alertes Slack/Teams
- [ ] Sauvegarde cloud (S3, Azure, GCP)

### Version 1.2 (Future)
- [ ] Machine Learning pour détection d'anomalies
- [ ] Clustering multi-serveur
- [ ] API REST pour intégrations
- [ ] Tableau de bord temps réel
- [ ] Support Windows/macOS

## 🆘 Support et Contribution

### Support
- 📧 Email : sysadmin@support.com
- 🐛 Issues : GitHub Issues
- 📖 Wiki : Documentation détaillée
- 💬 Chat : Discord/Slack

### Contribution
```bash
# Fork et clone
git clone https://github.com/user/sysadmin-scripts.git
cd sysadmin-scripts

# Créer une branche
git checkout -b feature/nouvelle-fonctionnalite

# Développer et tester
python -m pytest
python -m flake8 sysadmin.py

# Commiter et Push
git commit -m "Ajout nouvelle fonctionnalité"
git push origin feature/nouvelle-fonctionnalite

# Créer une Pull Request
```

---

## 📄 Licence

Ce projet est sous licence MIT. Voir le fichier `LICENSE` pour plus de détails.

---

**⚙️ Scripts d'Administration Système - Sécurité Informatique Niveau Intermédiaire**  
*Développé avec ❤️ pour l'automatisation et la surveillance système*