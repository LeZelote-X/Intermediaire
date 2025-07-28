# 📈 Analyseur de Logs de Sécurité

## 🎯 Description

L'Analyseur de Logs de Sécurité est un outil Python avancé conçu pour analyser les logs de serveurs web (Apache, Nginx) et les logs d'authentification système. Il détecte automatiquement les tentatives d'intrusion, analyse les patterns d'attaque et génère des rapports détaillés avec visualisations.

## ✨ Fonctionnalités Principales

### 🔍 Détection d'Attaques
- **SQL Injection** : Détection des tentatives d'injection SQL
- **Cross-Site Scripting (XSS)** : Identification des scripts malveillants
- **Local/Remote File Inclusion** : Détection des tentatives d'inclusion de fichiers
- **Brute Force** : Analyse des tentatives de connexion par force brute
- **Shell Injection** : Détection des injections de commandes système
- **Tool Scanning** : Identification des outils de scan (Nikto, SQLMap, Nmap, etc.)

### 📊 Analyse et Reporting
- **Rapports HTML** : Rapports visuels détaillés avec graphiques intégrés
- **Export JSON/CSV** : Données structurées pour intégration avec d'autres outils
- **Visualisations** : Graphiques matplotlib/seaborn pour analyse visuelle
- **Statistiques détaillées** : IPs suspectes, codes d'erreur, User-Agents

### 🚨 Système d'Alertes
- **Alertes email** : Notifications automatiques par SMTP
- **Seuils configurables** : Déclenchement d'alertes selon des critères personnalisés
- **Recommandations** : Suggestions d'actions correctives

### 🔧 Formats Supportés
- **Apache** : Combined Log Format, Common Log Format
- **Nginx** : Access logs format standard
- **Auth Logs** : SSH, Sudo (format syslog)

## 🚀 Installation

### Prérequis
- Python 3.8 ou supérieur
- pip (gestionnaire de paquets Python)

### Installation des dépendances
```bash
cd 07-analyseur-logs-securite
pip install -r requirements.txt
```

### Dépendances principales
- `pandas` : Manipulation et analyse de données
- `matplotlib` : Génération de graphiques
- `seaborn` : Visualisations statistiques avancées

## 📖 Utilisation

### Utilisation basique
```bash
# Analyser un log Apache
python log_analyzer.py -f /var/log/apache2/access.log

# Analyser un log Nginx
python log_analyzer.py -f /var/log/nginx/access.log -t nginx

# Générer un rapport JSON
python log_analyzer.py -f access.log --format json -o rapport.json
```

### Utilisation avancée
```bash
# Avec visualisations
python log_analyzer.py -f access.log --visualizations

# Avec alertes email
python log_analyzer.py -f access.log --email-alert --email-config email_config.json

# Analyse complète
python log_analyzer.py -f access.log --format html -o rapport.html --visualizations --threshold 5
```

### Configuration email
Créez un fichier `email_config.json` :
```json
{
    "smtp_server": "smtp.gmail.com",
    "port": 587,
    "username": "votre.email@gmail.com",
    "password": "votre_mot_de_passe",
    "to_email": "admin@example.com"
}
```

## 📊 Formats de Sortie

### Rapport HTML
Rapport interactif avec :
- Statistiques visuelles
- Tableaux détaillés des attaques
- Graphiques intégrés
- Recommandations de sécurité

### Rapport JSON
Format structuré contenant :
- Résumé des statistiques
- Détails des attaques détectées
- IPs suspectes avec compteurs
- Analyse des erreurs HTTP

### Rapport CSV
Export des attaques détectées avec :
- Type d'attaque
- Adresse IP source
- Timestamp
- URL/requête
- User-Agent

### Visualisations
Graphiques générés :
- Distribution des types d'attaques
- Top des IPs suspectes
- Répartition des codes d'erreur HTTP

## 🛡️ Types d'Attaques Détectées

### SQL Injection
- `UNION SELECT` statements
- Boolean-based injections (`1=1`, `2=2`)
- Database commands (`DROP TABLE`, `INSERT INTO`)
- Authentication bypass (`admin'--`)

### Cross-Site Scripting (XSS)
- Script tags malveillants
- Event handlers JavaScript
- Injections de code JavaScript
- Tentatives de vol de cookies

### File Inclusion
- Directory traversal (`../../../`)
- Tentatives d'accès aux fichiers système
- Inclusions de fichiers distants
- Protocoles dangereux (`file://`, `php://`)

### Brute Force
- Tentatives de connexion échouées
- Échecs d'authentification répétés
- Utilisateurs invalides
- Patterns de login suspects

### Shell Injection
- Commandes système (`cat`, `ls`, `wget`)
- Utilisation de backticks
- Substitution de commandes
- Injections de pipes

### Tool Scanning
- User-Agents d'outils de sécurité
- Signatures de scanners de vulnérabilités
- Tentatives de reconnaissance
- Scans automatisés

## 📈 Exemples de Rapports

### Statistiques Générales
```
🛡️ RAPPORT D'ANALYSE DE LOGS DE SÉCURITÉ
=========================================
• Attaques détectées: 45
• IPs suspectes: 12
• Erreurs HTTP: 234
• User-Agents uniques: 67
```

### Top des Attaques
```
🚨 ATTAQUES DÉTECTÉES
====================
🔴 SQL Injection (23 tentatives)
🔴 Tool Scan (12 tentatives)  
🔴 XSS (8 tentatives)
🔴 LFI/RFI (2 tentatives)
```

### IPs Suspectes
```
⚠️ TOP IPS SUSPECTES
===================
192.168.1.100 - 34 requêtes suspectes
10.0.0.50 - 28 requêtes suspectes
203.0.113.15 - 19 requêtes suspectes
```

## 🔧 Configuration Avancée

### Patterns d'Attaque Personnalisés
Modifiez la variable `attack_patterns` dans le code pour ajouter vos propres règles de détection.

### Seuils d'Alerte
Configurez les seuils via les paramètres CLI :
- `--threshold` : Nombre minimum d'attaques pour déclencher une alerte
- Codes d'erreur HTTP surveillés
- IPs à ignorer (whitelist)

### Formats de Logs Personnalisés
Ajoutez vos propres patterns regex dans `log_patterns` pour supporter d'autres formats.

## 🚨 Sécurité et Bonnes Pratiques

### Protection des Configurations
- Ne stockez jamais les mots de passe en dur
- Utilisez des variables d'environnement
- Chiffrez les fichiers de configuration sensibles
- Limitez les permissions sur les fichiers de logs

### Performance
- Pour des gros logs (>1GB), utilisez le traitement par chunks
- Activez la compression des rapports
- Considérez l'utilisation de bases de données pour les gros volumes
- Optimisez les expressions régulières

### Monitoring Continu
- Automatisez l'analyse avec des tâches cron
- Configurez la rotation des logs
- Surveillez les performances du système
- Archivez les anciens rapports

## 📚 API et Intégration

### Utilisation Programmatique
```python
from log_analyzer import LogAnalyzer

# Initialiser l'analyseur
analyzer = LogAnalyzer()

# Analyser un fichier
results = analyzer.analyze_log_file('/var/log/apache2/access.log', 'apache')

# Générer un rapport
report = analyzer.generate_report('json')

# Créer des visualisations
analyzer.create_visualizations('output_dir')
```

### Intégration SIEM
- Export JSON pour ingestion dans des SIEM
- Webhooks pour notifications en temps réel
- API REST pour interrogation des résultats
- Format CEF pour normalisation des logs

## 🐛 Résolution de Problèmes

### Problèmes Courants

**Erreur de parsing des logs :**
- Vérifiez le format du log avec `-t apache/nginx`
- Testez avec un petit échantillon de logs

**Pas de détection d'attaques :**
- Vérifiez que les patterns correspondent à vos logs
- Activez le mode verbose pour le debug

**Problèmes d'email :**
- Vérifiez la configuration SMTP
- Testez avec un compte de test
- Vérifiez les paramètres de sécurité (App Passwords)

**Erreurs de visualisation :**
- Vérifiez que matplotlib est installé
- Accordez les permissions d'écriture au répertoire de sortie

## 🔄 Mises à Jour et Maintenance

### Mise à Jour des Patterns
Les patterns d'attaque sont régulièrement mis à jour pour détecter les nouvelles menaces. Consultez la documentation pour les dernières signatures.

### Monitoring des Performances
- Surveillez l'utilisation mémoire pour les gros logs
- Optimisez les regex pour améliorer les performances
- Utilisez le profiling Python pour identifier les goulots d'étranglement

## 📞 Support et Contribution

### Signaler des Bugs
- Issues GitHub pour les rapports de bugs
- Documentation des étapes de reproduction
- Logs d'erreur complets

### Contribution
- Fork du projet pour les améliorations
- Tests unitaires requis pour les nouvelles fonctionnalités
- Documentation des changements

## 📄 Licence

Ce projet est distribué sous licence MIT. Voir le fichier LICENSE pour plus de détails.

---

**Auteur** : Assistant IA  
**Version** : 1.0  
**Date** : Juillet 2025  
**Catégorie** : Sécurité Informatique, Analyse de Logs