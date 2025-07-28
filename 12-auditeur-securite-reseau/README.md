# 🌐 Auditeur de Sécurité Réseau - Projet 12

## 📋 Description

L'Auditeur de Sécurité Réseau est un outil complet d'audit de sécurité d'infrastructure réseau. Il permet de découvrir automatiquement les équipements réseau, d'identifier les services exposés, de tester les mots de passe par défaut, et de générer des rapports détaillés avec des recommandations de sécurisation.

## 🎯 Objectifs du Projet

- **Découverte réseau** : Identification automatique des équipements connectés
- **Audit de sécurité** : Évaluation complète des vulnérabilités d'infrastructure
- **Tests d'intrusion** : Vérification des mots de passe par défaut sur services critiques
- **Évaluation des risques** : Calcul de scores de risque avec niveaux de criticité
- **Rapports détaillés** : Génération de rapports complets avec recommandations
- **Monitoring continu** : Surveillance automatisée des changements de sécurité

## 🚀 Fonctionnalités Principales

### 🔍 Découverte et Énumération Réseau
- **Scan réseau complet** : Détection automatique d'équipements via Nmap
- **Identification des équipements** : Hostname, adresse MAC, vendor, OS
- **Scan de ports avancé** : Détection des services avec versions
- **Cartographie réseau** : Création d'un inventaire détaillé des actifs

### 🛡️ Tests de Sécurité Avancés
- **Mots de passe par défaut** : Tests automatisés sur SSH, FTP, Telnet, HTTP, SNMP
- **Configuration des services** : Vérification des paramètres de sécurité
- **Protocoles non sécurisés** : Détection des services non chiffrés exposés
- **Interfaces d'administration** : Test d'accès aux consoles de gestion
- **Énumération de vulnérabilités** : Base de données intégrée des CVE

### 📊 Système de Scoring Intelligent
- **Score de risque** : Évaluation numérique de 0 à 100 par équipement
- **Niveaux de criticité** : 5 niveaux (SAFE, LOW, MEDIUM, HIGH, CRITICAL)
- **Pondération adaptative** : Calcul basé sur les ports, services et vulnérabilités
- **Priorisation automatique** : Identification des équipements nécessitant une action

### 📈 Rapports et Visualisations
- **Rapports JSON/HTML** : Export des données pour analyse et archivage
- **Interface web intégrée** : Dashboard interactif pour audit en temps réel
- **Statistiques historiques** : Suivi des tendances et évolution des risques
- **Recommandations personnalisées** : Conseils spécifiques par type de vulnérabilité

### 🔄 Intégrations et Automatisation
- **Base de données SQLite** : Stockage persistant des résultats d'audit
- **API REST** : Interface web pour intégration dans des workflows
- **Export multi-formats** : Compatibilité avec les outils SIEM et de monitoring
- **Scheduling intégré** : Audits programmés et monitoring continu

## 📦 Installation

### Prérequis
```bash
Python 3.8+
Nmap (installé sur le système)
SQLite3 (inclus dans Python)
Accès réseau pour les tests
```

### Installation des Dépendances
```bash
cd 12-auditeur-securite-reseau
pip install -r requirements.txt
```

### Installation de Nmap (selon votre système)
```bash
# Ubuntu/Debian
sudo apt-get install nmap

# CentOS/RHEL
sudo yum install nmap

# macOS (avec Homebrew)
brew install nmap

# Windows
# Télécharger depuis https://nmap.org/download.html
```

### Vérification de l'Installation
```bash
python network_auditor.py --help
nmap --version
```

## 🏃‍♂️ Utilisation

### Interface en Ligne de Commande

#### Audit basique d'un réseau
```bash
# Scan d'un réseau local
python network_auditor.py --network 192.168.1.0/24

# Scan avec affichage détaillé
python network_auditor.py --network 192.168.1.0/24 --detailed

# Exemple de sortie
🌐 AUDIT SÉCURITÉ RÉSEAU
================================================================================
🎯 Réseau analysé: 192.168.1.0/24
📅 Date d'audit: 2025-07-28 16:00:00
⏱️  Durée: 120.5 secondes
🔍 Équipements découverts: 15
⚠️  Équipements vulnérables: 8
🚨 Équipements haut risque: 3
```

#### Scan ciblé de ports spécifiques
```bash
# Ports critiques uniquement
python network_auditor.py --network 192.168.1.0/24 --ports 22,21,23,80,443,3389

# Plage de ports
python network_auditor.py --network 10.0.0.0/16 --ports 1-1000

# Ports spécifiques avec rapport
python network_auditor.py --network 192.168.1.0/24 --ports 22,80,443 --output audit.json --format json
```

#### Génération de rapports
```bash
# Rapport JSON
python network_auditor.py --network 192.168.1.0/24 --output rapport.json --format json

# Rapport HTML avec visualisations
python network_auditor.py --network 192.168.1.0/24 --output rapport.html --format html

# Affichage des statistiques globales
python network_auditor.py --stats
```

### Interface Web

#### Lancement du serveur web
```bash
python network_auditor.py --web
```

L'interface web sera accessible sur http://localhost:5000

#### Fonctionnalités web
- **Scan interactif** : Saisie de réseau et lancement d'audit en temps réel
- **Visualisation des résultats** : Affichage coloré par niveau de risque
- **Dashboard en temps réel** : Statistiques et métriques instantanées
- **Export de rapports** : Téléchargement des résultats au format souhaité

## 🔧 Fonctionnalités Avancées

### 🔍 Découverte d'Équipements Réseau

L'auditeur utilise plusieurs techniques pour découvrir les équipements :

```python
# Méthodes de découverte
1. Scan ICMP (ping sweep)
2. Scan ARP pour réseaux locaux
3. Résolution DNS inverse
4. Détection d'OS via fingerprinting
5. Identification de vendor par MAC OUI
```

**Exemple de résultat de découverte :**
```bash
📋 ÉQUIPEMENTS DÉTECTÉS
┌─────────────────┬─────────────────┬──────────────┬─────────┬───────┬─────────────────┬───────┐
│ IP              │ Hostname        │ OS           │ Risque  │ Score │ Ports           │ Vulns │
├─────────────────┼─────────────────┼──────────────┼─────────┼───────┼─────────────────┼───────┤
│ 192.168.1.1     │ router.local    │ Linux 4.4.X  │ MEDIUM  │ 42.0  │ 22,80,443       │ 2     │
│ 192.168.1.100   │ server.local    │ Ubuntu 20.04 │ HIGH    │ 75.5  │ 21,22,80,3306   │ 4     │
│ 192.168.1.200   │ printer.local   │ Unknown      │ CRITICAL│ 89.2  │ 23,80,161,9100  │ 6     │
└─────────────────┴─────────────────┴──────────────┴─────────┴───────┴─────────────────┴───────┘
```

### 🔐 Tests de Mots de Passe par Défaut

L'auditeur teste automatiquement les identifiants par défaut sur les services critiques :

#### Services SSH (Port 22)
```bash
Identifiants testés :
• admin/admin, root/root, admin/password
• root/password, admin/123456, user/user
• admin/pass, root/toor, guest/guest
```

#### Services FTP (Port 21)
```bash
Identifiants testés :
• anonymous/(vide), ftp/ftp, admin/admin
• admin/password, user/user, guest/guest
```

#### Services Telnet (Port 23)
```bash
Identifiants testés :
• admin/admin, root/root, admin/password
• user/user, guest/guest, admin/123456
```

#### Services HTTP/HTTPS (Ports 80/443)
```bash
Interfaces testées :
• /admin, /administrator, /login, /management
• /config, /setup, /control, /wp-admin
```

#### Services SNMP (Port 161)
```bash
Community strings testées :
• public, private, community, manager
```

### 🛡️ Base de Données des Vulnérabilités

L'auditeur intègre une base de données SQLite avec des vulnérabilités courantes :

```sql
-- Structure des vulnérabilités
CREATE TABLE service_vulnerabilities (
    id INTEGER PRIMARY KEY,
    service_name TEXT NOT NULL,        -- SSH, FTP, HTTP, etc.
    port INTEGER,                      -- Port du service
    vulnerability_type TEXT,           -- Type de vulnérabilité
    severity TEXT,                     -- CRITICAL, HIGH, MEDIUM, LOW
    description TEXT,                  -- Description détaillée
    default_credentials TEXT,          -- Identifiants par défaut (JSON)
    exploit_available BOOLEAN,         -- Exploit public disponible
    remediation TEXT,                  -- Recommandations de correction
    cve_ids TEXT                      -- CVE associés (JSON)
);
```

**Vulnérabilités incluses par défaut :**
- **SSH** : Identifiants par défaut, authentification faible
- **FTP** : Accès anonyme, identifiants par défaut
- **Telnet** : Protocole non chiffré, authentification faible
- **HTTP/HTTPS** : Interfaces d'admin exposées, en-têtes manquants
- **SNMP** : Community strings par défaut, version non sécurisée
- **SMB** : Accès anonyme, partages non sécurisés

### 📊 Calcul du Score de Risque

Le score de risque est calculé selon plusieurs critères :

```python
def calculate_risk_score(device):
    score = 0.0
    
    # Points pour les ports ouverts (2 points par port)
    score += len(device.open_ports) * 2.0
    
    # Bonus pour les ports critiques (10 points)
    critical_ports = [21, 22, 23, 135, 139, 445, 3389, 161]
    for port in device.open_ports:
        if port in critical_ports:
            score += 10.0
    
    # Points pour les vulnérabilités (selon sévérité)
    severity_scores = {
        'CRITICAL': 25.0,  # Vulnérabilité critique
        'HIGH': 15.0,      # Vulnérabilité importante
        'MEDIUM': 10.0,    # Vulnérabilité modérée
        'LOW': 5.0         # Vulnérabilité mineure
    }
    
    for vuln in device.vulnerabilities:
        score += severity_scores.get(vuln.severity, 5.0)
    
    # Bonus pour les services non chiffrés (5 points)
    insecure_ports = [21, 23, 80, 139, 445]
    for port in device.open_ports:
        if port in insecure_ports:
            score += 5.0
    
    return min(score, 100.0)  # Limité à 100
```

**Niveaux de risque :**
```bash
Score 0-19   : SAFE      (Équipement sécurisé)
Score 20-39  : LOW       (Risque faible)
Score 40-59  : MEDIUM    (Risque modéré - Action sous 7 jours)
Score 60-79  : HIGH      (Risque élevé - Action sous 24h)
Score 80-100 : CRITICAL  (Risque critique - Action immédiate)
```

## 🎯 Exemples d'Utilisation Avancés

### 1. Audit de Conformité Sécurité

```bash
# Script d'audit de conformité PCI DSS
python network_auditor.py --network 192.168.100.0/24 --detailed --output pci_audit.html --format html

# Vérification des critères :
# ✅ Aucun service non chiffré sur le réseau de cartes
# ❌ 3 équipements avec mots de passe par défaut détectés
# ⚠️  Interface Telnet active sur 192.168.100.50
```

### 2. Monitoring de Parc de Serveurs

```python
# Script de monitoring automatisé
import schedule
from network_auditor import NetworkAuditor

def daily_security_check():
    auditor = NetworkAuditor()
    
    # Réseaux critiques à surveiller
    critical_networks = [
        '10.0.1.0/24',    # Serveurs de production
        '10.0.2.0/24',    # Infrastructure réseau
        '10.0.10.0/24'    # Serveurs de base de données
    ]
    
    for network in critical_networks:
        result = auditor.audit_network(network)
        
        # Alertes si équipements à haut risque
        if result.high_risk_devices > 0:
            send_alert(f"🚨 {result.high_risk_devices} équipements critiques sur {network}")
        
        # Génération de rapport quotidien
        report_file = f"daily_audit_{network.replace('/', '_')}.html"
        with open(report_file, 'w') as f:
            f.write(auditor.generate_report(result, 'html'))

# Programmer l'audit quotidien à 2h du matin
schedule.every().day.at("02:00").do(daily_security_check)
```

### 3. Intégration avec SIEM/SOAR

```python
# Intégration Splunk
def send_to_splunk(audit_result):
    import requests
    
    splunk_url = "https://splunk.company.com:8088/services/collector"
    splunk_token = "your-hec-token"
    
    for device in audit_result.devices_found:
        event = {
            "timestamp": audit_result.timestamp.isoformat(),
            "event_type": "network_audit",
            "ip_address": device.ip_address,
            "risk_score": device.risk_score,
            "risk_level": device.risk_level,
            "vulnerabilities": len(device.vulnerabilities),
            "open_ports": device.open_ports
        }
        
        payload = {
            "event": event,
            "sourcetype": "network_audit",
            "index": "security"
        }
        
        headers = {
            'Authorization': f'Splunk {splunk_token}',
            'Content-Type': 'application/json'
        }
        
        requests.post(splunk_url, headers=headers, json=payload)
```

### 4. Tests de Pénétration Automatisés

```bash
# Audit approfondi d'un serveur critique
python network_auditor.py --network 192.168.1.50/32 --ports 1-65535 --detailed

# Résultat détaillé
🔍 AUDIT APPROFONDI - 192.168.1.50
================================================================================
🖥️  Serveur: database-srv.company.com
🔧 OS détecté: Linux Ubuntu 18.04.6 LTS
📊 Score de risque: 78.5/100 (HIGH)
⚠️  Action requise: Sous 24 heures

🔓 VULNÉRABILITÉS CRITIQUES DÉTECTÉES:
┌─────────────────┬─────────────────┬─────────┬─────────────────────────────┐
│ CVE ID          │ Service         │ Sévérité │ Description                 │
├─────────────────┼─────────────────┼─────────┼─────────────────────────────┤
│ Default-SSH-001 │ SSH (22)        │ CRITICAL │ admin:admin fonctionne      │
│ MySQL-Exp-001   │ MySQL (3306)    │ HIGH     │ Base exposée publiquement  │
│ Apache-Conf-001 │ HTTP (80)       │ MEDIUM   │ En-têtes sécurité manquants │
└─────────────────┴─────────────────┴─────────┴─────────────────────────────┘

💡 RECOMMANDATIONS PRIORITAIRES:
1. 🔑 Changer immédiatement le mot de passe SSH admin
2. 🔒 Placer MySQL derrière un firewall
3. 🛡️  Configurer les en-têtes de sécurité Apache
4. 🚫 Désactiver les comptes non utilisés
```

## 📊 Architecture Technique

### Structure du Code
```
NetworkAuditor (classe principale)
├── discover_network_devices()     # Découverte d'équipements
├── scan_device_ports()           # Scan de ports et services
├── analyze_device_security()     # Analyse de sécurité
├── test_default_credentials()    # Tests d'identifiants
├── calculate_risk_score()        # Calcul de score de risque
├── generate_recommendations()    # Génération de conseils
├── generate_report()             # Création de rapports
└── audit_network()              # Orchestration complète
```

### Base de Données SQLite
```sql
-- Équipements réseau découverts
network_devices (
    ip_address, hostname, mac_address, vendor, device_type,
    os_detection, open_ports, services, vulnerabilities,
    risk_score, risk_level, last_seen
)

-- Vulnérabilités de services
service_vulnerabilities (
    service_name, port, vulnerability_type, severity,
    description, default_credentials, exploit_available,
    remediation, cve_ids
)

-- Résultats d'audit historiques
audit_results (
    network_range, devices_found, vulnerable_devices,
    high_risk_devices, services_summary, vulnerabilities_summary,
    scan_duration, timestamp, recommendations
)

-- Historique des scans de ports
port_scans (
    device_ip, port, service, version, state, timestamp
)
```

### Threading et Performance
- **Découverte parallèle** : Scan simultané de plusieurs équipements
- **Tests de services** : Vérifications en parallèle des mots de passe
- **Gestion des timeouts** : Évite les blocages sur équipements non réactifs
- **Pool de threads configurable** : Adaptation à la capacité réseau

## 🔧 Configuration Avancée

### Variables d'Environnement
```bash
export NETWORK_AUDITOR_DB_PATH="/path/to/custom.db"
export NETWORK_AUDITOR_TIMEOUT=30
export NETWORK_AUDITOR_MAX_THREADS=10
export NETWORK_AUDITOR_LOG_LEVEL=INFO
```

### Personnalisation des Tests
```python
# Ajouter des identifiants personnalisés
auditor = NetworkAuditor()
auditor.default_credentials['ssh'].extend([
    ('custom_user', 'custom_pass'),
    ('service_account', 'company123')
])

# Ajouter des ports à scanner
auditor.common_ports.extend([8443, 9443, 10443])

# Définir des services critiques spécifiques
auditor.critical_services[8080] = 'Custom Web Service'
```

### Intégration d'API Externes
```python
# Enrichissement avec des bases de vulnérabilités externes
def update_vulnerabilities_from_nvd():
    """Mettre à jour depuis la base NVD du NIST"""
    import requests
    
    response = requests.get('https://services.nvd.nist.gov/rest/json/cves/1.0/')
    cve_data = response.json()
    
    for cve in cve_data['result']['CVE_Items']:
        # Traiter et insérer les nouvelles vulnérabilités
        auditor.add_vulnerability_from_cve(cve)
```

## 🚀 Performance et Optimisation

### Métriques de Performance
```bash
# Temps de scan moyens (résultats typiques)
Réseau /24 (256 IPs):        2-5 minutes
Réseau /16 (65536 IPs):      30-60 minutes
Scan complet d'un serveur:   30-60 secondes
Test d'identifiants SSH:     1-3 secondes par compte

# Utilisation des ressources
Mémoire: 100-300 MB selon la taille du réseau
CPU: Modéré (I/O bound sur réseau)
Réseau: 1-10 MB par audit selon les tests effectués
```

### Optimisations Implémentées
- **Threading adaptatif** : Ajustement automatique selon la latence réseau
- **Cache DNS** : Réduction des requêtes de résolution
- **Batch processing** : Groupement des requêtes pour efficacité
- **Timeouts intelligents** : Adaptation aux temps de réponse observés

## 🧪 Tests et Validation

### Lancement des Tests Unitaires
```bash
# Tests complets avec couverture
python test_network_auditor.py

# Tests spécifiques
python -m pytest test_network_auditor.py::TestNetworkAuditor::test_1_database_initialization -v

# Résultats attendus
🧪 TESTS EXHAUSTIFS - AUDITEUR SÉCURITÉ RÉSEAU
================================================================================
🗄️ Test 1: Initialisation de la base de données
--------------------------------------------------
   ✅ Table network_devices créée
   ✅ Table service_vulnerabilities créée
   ✅ Table audit_results créée
   ✅ Table port_scans créée
   ✅ 6 vulnérabilités d'exemple chargées
✅ Initialisation base de données validée

[... 14 autres tests ...]

📊 RÉSULTATS DES TESTS
✅ Tests réussis: 15
❌ Tests échoués: 0
📈 Taux de réussite: 100.0%
```

### Tests d'Intégration
```bash
# Lancer les tests backend complets
python backend_test.py

# Tests d'interface web
python network_auditor.py --web &
curl -X POST http://localhost:5000/audit -H "Content-Type: application/json" -d '{"network":"127.0.0.1/32"}'
```

### Validation Manuelle
```bash
# Test avec équipement de laboratoire
python network_auditor.py --network 192.168.56.0/24 --detailed

# Test de performance sur gros réseau
time python network_auditor.py --network 10.0.0.0/16 --ports 22,80,443
```

## 🔍 Cas d'Usage Spécialisés

### 1. Audit de Conformité Réglementaire

```bash
# PCI DSS - Environnement de traitement de cartes
python network_auditor.py --network 192.168.200.0/24 --detailed --output pci_compliance.html --format html

# ISO 27001 - Audit de sécurité générale
python network_auditor.py --network 10.0.0.0/8 --ports 22,80,443,3389 --output iso27001_audit.json --format json

# ANSSI - Critères français de sécurité
python network_auditor.py --network 172.16.0.0/12 --detailed --output anssi_audit.html --format html
```

### 2. Pentest et Red Team

```bash
# Reconnaissance initiale
python network_auditor.py --network target.company.com/24 --ports 1-1000

# Identification des cibles prioritaires
python network_auditor.py --network 192.168.1.0/24 --detailed | grep -E "(CRITICAL|HIGH)"

# Test d'identifiants sur cibles identifiées
python network_auditor.py --network 192.168.1.50/32 --detailed
```

### 3. Audit de Sécurité IoT

```python
# Configuration spécialisée pour IoT
auditor = NetworkAuditor()

# Ports IoT spécifiques
iot_ports = [
    1883,  # MQTT
    5683,  # CoAP
    8883,  # MQTT over SSL
    502,   # Modbus
    102,   # IEC 104
    20000, # DNP3
    47808  # BACnet
]

auditor.common_ports.extend(iot_ports)

# Identifiants IoT courants
iot_credentials = [
    ('admin', '12345'),
    ('root', 'vizxv'),
    ('admin', 'admin'),
    ('user', 'user'),
    ('', '')  # Pas d'authentification
]

auditor.default_credentials['iot'] = iot_credentials
```

### 4. Monitoring de Changements

```python
# Détection de nouveaux équipements
def detect_network_changes():
    current_scan = auditor.audit_network('192.168.1.0/24')
    
    # Comparer avec le scan précédent
    previous_scan = get_last_audit_result()
    
    if previous_scan:
        # Nouveaux équipements
        current_ips = {d.ip_address for d in current_scan.devices_found}
        previous_ips = {d.ip_address for d in previous_scan.devices_found}
        
        new_devices = current_ips - previous_ips
        missing_devices = previous_ips - current_ips
        
        if new_devices:
            send_alert(f"🆕 Nouveaux équipements: {new_devices}")
        
        if missing_devices:
            send_alert(f"📴 Équipements disparus: {missing_devices}")
        
        # Changements de niveau de risque
        for current_device in current_scan.devices_found:
            previous_device = find_device_in_scan(previous_scan, current_device.ip_address)
            if previous_device and current_device.risk_level != previous_device.risk_level:
                send_alert(f"📈 {current_device.ip_address}: Risque {previous_device.risk_level} → {current_device.risk_level}")
```

## 📚 Ressources et Références

### Documentation Technique
- [Nmap Official Documentation](https://nmap.org/docs.html)
- [NIST Cybersecurity Framework](https://www.nist.gov/cyberframework)
- [OWASP Testing Guide](https://owasp.org/www-project-web-security-testing-guide/)

### Bases de Vulnérabilités
- [National Vulnerability Database](https://nvd.nist.gov/)
- [CVE Database](https://cve.mitre.org/)
- [Exploit Database](https://www.exploit-db.com/)

### Standards de Sécurité
- [ISO/IEC 27001](https://www.iso.org/isoiec-27001-information-security.html)
- [PCI DSS](https://www.pcisecuritystandards.org/)
- [ANSSI Guidelines](https://www.ssi.gouv.fr/)

### Outils Complémentaires
- [OpenVAS](https://www.openvas.org/) - Scanner de vulnérabilités
- [Nessus](https://www.tenable.com/products/nessus) - Scanner professionnel
- [Metasploit](https://www.metasploit.com/) - Framework de test d'intrusion

## 🚀 Roadmap et Améliorations

### Version 1.1 (Prévue)
- [ ] Intégration avec l'API NVD pour les vulnérabilités
- [ ] Support des équipements réseau (switches, routeurs)
- [ ] Détection de malware sur équipements Windows
- [ ] Plugin system pour règles personnalisées

### Version 1.2 (Future)
- [ ] Interface web avancée avec dashboard temps réel
- [ ] Support des protocoles IPv6
- [ ] Intégration native avec Splunk/ELK
- [ ] Machine learning pour détection d'anomalies
- [ ] Support des environnements cloud (AWS, Azure, GCP)

### Version 2.0 (Long terme)
- [ ] Architecture distribuée pour audits à grande échelle
- [ ] API REST complète pour intégrations
- [ ] Support des containers et orchestrateurs
- [ ] Intelligence artificielle pour priorisation des risques

## 🆘 Dépannage

### Problèmes Courants

#### Nmap non trouvé
```
Erreur: [Errno 2] No such file or directory: 'nmap'
```
**Solution** : Installer Nmap sur le système
```bash
# Ubuntu/Debian
sudo apt-get install nmap

# CentOS/RHEL
sudo yum install nmap
```

#### Permissions insuffisantes
```
Erreur: You requested a scan type which requires root privileges
```
**Solution** : Exécuter avec des privilèges élevés ou utiliser des scans TCP connect
```bash
sudo python network_auditor.py --network 192.168.1.0/24
```

#### Timeout lors des scans
```
Erreur: Timeout during network discovery
```
**Solution** : Augmenter les timeouts ou réduire la plage de scan
```bash
python network_auditor.py --network 192.168.1.0/28 --threads 5
```

#### Base de données verrouillée
```
Erreur: database is locked
```
**Solution** : Fermer les autres instances de l'auditeur

### Mode Debug
```bash
# Activer les logs détaillés
export NETWORK_AUDITOR_LOG_LEVEL=DEBUG
python network_auditor.py --network 192.168.1.0/24

# Logs dans fichier
python network_auditor.py --network 192.168.1.0/24 2>&1 | tee audit_debug.log
```

### Support et Communauté
- **Issues** : Signaler les bugs via les issues GitHub
- **Discussions** : Poser des questions dans les discussions
- **Contributions** : Pull requests bienvenues
- **Documentation** : Améliorations de documentation appréciées

## 📄 Licence

Ce projet est sous licence MIT. Voir le fichier `LICENSE` pour plus de détails.

---

**🌐 Auditeur de Sécurité Réseau - Sécurité Informatique Niveau Intermédiaire**  
*Développé avec ❤️ pour la sécurisation des infrastructures réseau*

---

## 👨‍💻 Auteur

**Assistant IA**  
*Projet développé dans le cadre de la série "Sécurité Informatique - Niveau Intermédiaire"*

Pour toute question, amélioration ou contribution, n'hésitez pas à participer au projet !

## 🙏 Remerciements

- **Nmap Team** pour l'excellent outil de scan réseau
- **Python Security Community** pour les bibliothèques de sécurité
- **NIST** pour les standards et bases de vulnérabilités
- **OWASP** pour les guides de sécurité web
- **Communauté Open Source** pour l'inspiration et le partage de connaissances