# 🎣 Détecteur de Phishing - Projet 10

## 📋 Description

Le Détecteur de Phishing est un outil avancé de sécurité informatique conçu pour analyser les URLs suspectes et détecter les tentatives de phishing. Il combine plusieurs techniques d'analyse pour évaluer le risque de sécurité d'une URL et identifier les indicateurs de phishing.

## 🎯 Objectifs du Projet

- **Détection automatique** : Identification des URLs de phishing par analyse multi-critères
- **Vérification SSL** : Contrôle de la validité et de la sécurité des certificats SSL
- **Analyse de similarité** : Détection des domaines similaires aux sites légitimes (typosquatting)
- **Base de données** : Gestion des domaines malveillants connus
- **Interface utilisateur** : CLI et interface web pour une utilisation facile
- **Rapports détaillés** : Génération de rapports complets avec statistiques

## 🚀 Fonctionnalités Principales

### 🔍 Analyse Multi-critères
- **Structure d'URL** : Détection d'adresses IP, domaines longs, sous-domaines multiples
- **Certificats SSL** : Vérification de l'existence, validité et émetteur des certificats
- **Analyse de domaine** : Vérification WHOIS, âge du domaine, similarité
- **Contenu web** : Analyse des formulaires, patterns suspects, liens externes

### 🛡️ Indicateurs de Phishing
- **URLs suspectes** : Adresses IP, TLD suspects, paramètres de redirection
- **Domaines frauduleux** : Typosquatting, domaines récents, informations WHOIS manquantes
- **Contenu malveillant** : Formulaires non sécurisés, patterns de phishing
- **Certificats SSL** : Certificats expirés, autorités non reconnues

### 📊 Système de Scoring
- **Score de risque** : Évaluation numérique de 0 à 100
- **Niveaux de risque** : SAFE, LOW, MEDIUM, HIGH, CRITICAL
- **Seuils configurables** : Personnalisation des niveaux d'alerte

### 🎯 Base de Données
- **Domaines malveillants** : Liste maintenue de sites de phishing connus
- **Historique d'analyse** : Stockage des résultats et statistiques
- **Rapports** : Génération de statistiques et tendances

## 📦 Installation

### Prérequis
```bash
Python 3.8+
SQLite3 (inclus dans Python)
Connexion Internet pour l'analyse en temps réel
```

### Installation des Dépendances
```bash
cd 10-detecteur-phishing
pip install -r requirements.txt
```

### Vérification de l'Installation
```bash
python phishing_detector.py --help
```

## 🏃‍♂️ Utilisation

### Interface en Ligne de Commande

#### Analyse d'une URL unique
```bash
# Analyse basique
python phishing_detector.py --url https://example.com

# Analyse détaillée
python phishing_detector.py --url https://example.com --detailed

# Exemple de sortie
🎣 ANALYSE DE PHISHING
================================================================================
📋 URL: https://suspicious-site.tk
🎯 Score de risque: 75.0/100
⚠️  Niveau: HIGH
🔍 Phishing détecté: OUI
⏰ Analysé le: 2025-07-28 15:30:00

🚨 INDICATEURS DÉTECTÉS:
  1. TLD suspect: tk
  2. Domaine similaire à facebook.com (similarité: 85%)
  3. Certificat SSL expiré
  4. Formulaire de mot de passe détecté
  5. Pattern suspect détecté: verify.*account.*now
```

#### Analyse de multiples URLs
```bash
# À partir d'un fichier
python phishing_detector.py --file urls.txt

# Liste directe
python phishing_detector.py --batch https://site1.com https://site2.com https://site3.com

# Exemple de fichier urls.txt
https://example.com
https://suspicious-site.tk
https://192.168.1.1/login
https://verify-account-now.com
```

#### Gestion des domaines malveillants
```bash
# Ajouter un domaine malveillant
python phishing_detector.py --add-malicious phishing-site.com

# Voir les statistiques
python phishing_detector.py --stats

# Exemple de sortie statistiques
📊 STATISTIQUES
Total des scans: 156
Phishing détecté: 23
Taux de détection: 14.7%
Score moyen: 32.1

📈 RÉPARTITION PAR NIVEAU:
  SAFE: 89
  LOW: 34
  MEDIUM: 20
  HIGH: 10
  CRITICAL: 3
```

#### Génération de rapports
```bash
# Rapport JSON
python phishing_detector.py --stats --output rapport.json --format json

# Rapport HTML
python phishing_detector.py --stats --output rapport.html --format html
```

### Interface Web

#### Lancement du serveur web
```bash
python phishing_detector.py --web
```

L'interface web sera accessible sur http://localhost:5000

#### Fonctionnalités web
- **Analyse en temps réel** : Saisie d'URL et analyse immédiate
- **Affichage des résultats** : Score, niveau de risque, indicateurs
- **Interface intuitive** : Design responsive et convivial

## 🔧 Configuration Avancée

### Base de Données
```python
# Utiliser une base de données personnalisée
python phishing_detector.py --db /path/to/custom.db --url https://example.com
```

### Personnalisation des Seuils
```python
# Dans le code, modifier la méthode calculate_risk_level
def calculate_risk_level(self, score: float) -> str:
    if score >= 80:    # Critique
        return "CRITICAL"
    elif score >= 60:  # Élevé
        return "HIGH"
    elif score >= 40:  # Moyen
        return "MEDIUM"
    elif score >= 20:  # Faible
        return "LOW"
    else:              # Sûr
        return "SAFE"
```

### Ajout de Patterns Personnalisés
```python
# Modifier les patterns dans load_phishing_patterns()
'content_patterns': [
    r'votre_pattern_personnalisé',
    r'urgent\s+action\s+required',
    r'click\s+here\s+immediately'
]
```

## 🧪 Tests et Validation

### Lancement des Tests
```bash
# Tests unitaires
pytest test_phishing_detector.py -v

# Tests avec couverture
pytest test_phishing_detector.py --cov=phishing_detector --cov-report=html

# Tests spécifiques
pytest test_phishing_detector.py::TestPhishingDetector::test_analyze_url_structure_ip_address -v
```

### Validation Manuelle
```bash
# Test avec des URLs connues
python phishing_detector.py --url https://www.google.com  # Devrait être SAFE
python phishing_detector.py --url https://192.168.1.1/login  # Devrait être risqué

# Test avec des domaines similaires
python phishing_detector.py --url https://goog1e.com  # Devrait détecter la similarité
```

## 📊 Algorithmes de Détection

### 1. Analyse Structurelle d'URL
```python
def analyze_url_structure(self, url: str) -> Dict[str, Any]:
    # Détection d'adresses IP
    if re.match(r'^[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}$', domain):
        score += 30.0
    
    # Longueur excessive du domaine
    if len(domain) > 50:
        score += 15.0
    
    # Multiples sous-domaines
    if len(subdomains) > 4:
        score += 10.0
    
    # TLD suspects
    if tld in ['tk', 'ml', 'ga', 'cf']:
        score += 20.0
```

### 2. Vérification SSL
```python
def check_ssl_certificate(self, url: str) -> Dict[str, Any]:
    # Absence de HTTPS
    if parsed.scheme != 'https':
        score += 25.0
    
    # Certificat expiré
    if not_after < datetime.now():
        score += 30.0
    
    # Autorité non reconnue
    if not any(ca in issuer for ca in trusted_cas):
        score += 15.0
```

### 3. Analyse de Similarité
```python
def check_domain_similarity(self, domain: str) -> Optional[Dict[str, Any]]:
    for legitimate in self.legitimate_domains:
        similarity = fuzz.ratio(domain, legitimate)
        if similarity > 80 and domain != legitimate:
            score += 25.0
```

### 4. Analyse de Contenu
```python
def analyze_content(self, url: str) -> Dict[str, Any]:
    # Formulaires de mot de passe
    if 'password' in input_types:
        score += 20.0
    
    # Formulaires non sécurisés
    if action.startswith('http://'):
        score += 25.0
    
    # Patterns suspects
    for pattern in self.phishing_patterns['content_patterns']:
        if re.search(pattern, content_lower):
            score += 10.0
```

## 🎯 Cas d'Usage

### 1. Vérification d'Emails de Phishing
```bash
# Analyser les liens dans un email suspect
python phishing_detector.py --url https://verify-account-urgent.tk
```

### 2. Audit de Sécurité
```bash
# Analyser une liste de domaines suspects
python phishing_detector.py --file domaines_suspects.txt --output audit_report.html --format html
```

### 3. Monitoring Continu
```bash
# Script de monitoring automatique
#!/bin/bash
while IFS= read -r url; do
    python phishing_detector.py --url "$url" >> monitoring.log
done < urls_to_monitor.txt
```

### 4. Intégration avec des Outils de Sécurité
```python
# Exemple d'intégration avec un script personnalisé
from phishing_detector import PhishingDetector

detector = PhishingDetector()
result = detector.analyze_url('https://suspicious-site.com')

if result.is_phishing:
    # Envoyer une alerte
    send_security_alert(result.url, result.risk_score)
    
    # Bloquer le domaine
    block_domain(result.url)
```

## 📈 Exemples de Résultats

### Site Légitime (Score: 5/100)
```
📋 URL: https://www.google.com
🎯 Score de risque: 5.0/100
⚠️  Niveau: SAFE
🔍 Phishing détecté: NON

🚨 INDICATEURS DÉTECTÉS:
  (Aucun indicateur suspect détecté)
```

### Site Suspect (Score: 75/100)
```
📋 URL: https://secure-login-verify.tk
🎯 Score de risque: 75.0/100
⚠️  Niveau: HIGH
🔍 Phishing détecté: OUI

🚨 INDICATEURS DÉTECTÉS:
  1. TLD suspect: tk
  2. Mot-clé suspect: secure
  3. Mot-clé suspect: login
  4. Mot-clé suspect: verify
  5. Domaine récent (moins de 30 jours)
  6. Certificat SSL expire bientôt
```

### Site Malveillant (Score: 95/100)
```
📋 URL: https://192.168.1.1/paypal-login.php
🎯 Score de risque: 95.0/100
⚠️  Niveau: CRITICAL
🔍 Phishing détecté: OUI

🚨 INDICATEURS DÉTECTÉS:
  1. URL utilise une adresse IP au lieu d'un domaine
  2. Domaine similaire à paypal.com (similarité: 90%)
  3. Site non sécurisé (pas HTTPS)
  4. Formulaire de mot de passe détecté
  5. Pattern suspect détecté: login
  6. Beaucoup de liens externes (15)
```

## 🔒 Sécurité et Limitations

### Limitations
- **Faux positifs** : Certains sites légitimes peuvent être signalés comme suspects
- **Contournement** : Les attaquants peuvent adapter leurs techniques
- **Dépendance réseau** : Nécessite une connexion Internet pour l'analyse complète
- **Performance** : L'analyse peut être lente pour de nombreuses URLs

### Bonnes Pratiques
1. **Vérification manuelle** : Toujours vérifier les résultats suspects
2. **Mise à jour régulière** : Maintenir la base de domaines malveillants
3. **Combinaison d'outils** : Utiliser avec d'autres outils de sécurité
4. **Formation** : Sensibiliser les utilisateurs aux techniques de phishing

## 🛠️ Développement et Contribution

### Structure du Code
```
phishing_detector.py
├── PhishingDetector (classe principale)
│   ├── analyze_url()          # Analyse complète d'une URL
│   ├── analyze_url_structure() # Analyse de la structure
│   ├── check_ssl_certificate() # Vérification SSL
│   ├── analyze_domain()       # Analyse du domaine
│   ├── analyze_content()      # Analyse du contenu
│   └── batch_analyze()        # Analyse en lot
├── PhishingResult (dataclass)
└── Fonctions utilitaires
```

### Ajout de Nouvelles Fonctionnalités
1. **Nouveaux indicateurs** : Ajouter dans les méthodes d'analyse
2. **Nouveaux patterns** : Modifier `load_phishing_patterns()`
3. **Nouveaux formats** : Étendre `generate_report()`
4. **Nouvelles interfaces** : Créer de nouveaux endpoints web

### Tests
```bash
# Ajouter de nouveaux tests
class TestNouveauIndicateur:
    def test_detection_nouvel_indicateur(self):
        detector = PhishingDetector()
        result = detector.analyze_url('https://example-avec-indicateur.com')
        assert 'nouvel indicateur' in result.indicators
```

## 🚀 Améliorations Futures

### Version 1.1 (Prévue)
- [ ] Machine Learning pour améliorer la détection
- [ ] API REST pour intégration
- [ ] Dashboard web avancé
- [ ] Support de l'analyse en temps réel

### Version 1.2 (Future)
- [ ] Intégration avec des services de renseignement sur les menaces
- [ ] Analyse comportementale avancée
- [ ] Support multi-langues
- [ ] Notifications push

## 🆘 Dépannage

### Problèmes Courants

#### Erreur de connexion réseau
```
Erreur lors de la récupération du contenu: Connection timeout
```
**Solution** : Vérifier la connexion Internet et les paramètres proxy

#### Erreur SSL
```
Erreur SSL: certificate verify failed
```
**Solution** : Utiliser `verify=False` dans les requêtes (en mode test uniquement)

#### Base de données verrouillée
```
database is locked
```
**Solution** : Fermer les autres instances du programme

### Mode Debug
```bash
# Activer les logs détaillés
import logging
logging.basicConfig(level=logging.DEBUG)
```

## 📚 Références

### Technologies Utilisées
- **Python 3.8+** : Langage principal
- **SQLite** : Base de données
- **Requests** : Requêtes HTTP
- **BeautifulSoup** : Parsing HTML
- **Flask** : Interface web
- **FuzzyWuzzy** : Comparaison de chaînes

### Standards de Sécurité
- **OWASP Top 10** : Bonnes pratiques de sécurité web
- **RFC 3986** : Syntaxe des URI
- **RFC 5280** : Certificats X.509

### Ressources Utiles
- [OWASP Phishing Guide](https://owasp.org/www-community/attacks/Phishing)
- [Anti-Phishing Working Group](https://apwg.org/)
- [PhishTank](https://phishtank.org/) : Base de données de phishing

## 📄 Licence

Ce projet est sous licence MIT. Voir le fichier `LICENSE` pour plus de détails.

---

**🎣 Détecteur de Phishing - Sécurité Informatique Niveau Intermédiaire**  
*Développé avec ❤️ pour la lutte contre le phishing et la sensibilisation à la sécurité*

---

## 👨‍💻 Auteur

**Assistant IA**  
*Projet développé dans le cadre de la série "Sécurité Informatique - Niveau Intermédiaire"*

Pour toute question ou amélioration, n'hésitez pas à contribuer au projet !