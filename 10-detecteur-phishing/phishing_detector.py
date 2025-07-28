#!/usr/bin/env python3
"""
🎣 Détecteur de Phishing - Projet 10
Analyse des URLs suspectes, vérification SSL et détection de domaines malveillants
"""

import re
import ssl
import socket
import hashlib
import sqlite3
import json
import logging
import threading
import time
import argparse
import sys
import os
from datetime import datetime, timedelta
from urllib.parse import urlparse, parse_qs
from typing import Dict, List, Tuple, Optional, Any
from dataclasses import dataclass
from pathlib import Path

import requests
from bs4 import BeautifulSoup
import tldextract
from fuzzywuzzy import fuzz
import whois
from colorama import init, Fore, Style
from tabulate import tabulate

# Initialisation colorama
init(autoreset=True)

# Configuration du logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s',
    handlers=[
        logging.FileHandler('phishing_detector.log'),
        logging.StreamHandler()
    ]
)
logger = logging.getLogger(__name__)

@dataclass
class PhishingResult:
    """Résultat d'analyse de phishing"""
    url: str
    risk_score: float
    risk_level: str
    indicators: List[str]
    ssl_info: Dict[str, Any]
    domain_info: Dict[str, Any]
    content_analysis: Dict[str, Any]
    timestamp: datetime
    is_phishing: bool

class PhishingDetector:
    """Détecteur de phishing principal"""
    
    def __init__(self, db_path: str = "phishing_detection.db"):
        self.db_path = db_path
        self.session = requests.Session()
        self.session.headers.update({
            'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/91.0.4472.124 Safari/537.36'
        })
        
        # Initialiser la base de données
        self.init_database()
        
        # Charger les listes de domaines malveillants
        self.load_malicious_domains()
        
        # Charger les patterns de phishing
        self.load_phishing_patterns()
        
        # Mots-clés suspects
        self.suspicious_keywords = [
            'login', 'signin', 'verify', 'account', 'suspended', 'confirm',
            'update', 'secure', 'bank', 'paypal', 'amazon', 'microsoft',
            'apple', 'google', 'facebook', 'urgent', 'immediate', 'expire',
            'click', 'here', 'now', 'limited', 'offer', 'free', 'prize',
            'winner', 'congratulations', 'suspended', 'locked', 'blocked'
        ]
        
        # Domaines légitimes connus
        self.legitimate_domains = [
            'google.com', 'facebook.com', 'amazon.com', 'microsoft.com',
            'apple.com', 'paypal.com', 'ebay.com', 'twitter.com',
            'linkedin.com', 'instagram.com', 'youtube.com', 'github.com',
            'stackoverflow.com', 'reddit.com', 'wikipedia.org'
        ]
    
    def init_database(self):
        """Initialiser la base de données SQLite"""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        
        # Table pour les résultats d'analyse
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS phishing_results (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                url TEXT NOT NULL,
                risk_score REAL NOT NULL,
                risk_level TEXT NOT NULL,
                indicators TEXT,
                ssl_info TEXT,
                domain_info TEXT,
                content_analysis TEXT,
                timestamp TEXT NOT NULL,
                is_phishing BOOLEAN NOT NULL
            )
        ''')
        
        # Table pour les domaines malveillants
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS malicious_domains (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                domain TEXT UNIQUE NOT NULL,
                category TEXT,
                date_added TEXT NOT NULL,
                source TEXT
            )
        ''')
        
        # Table pour les rapports
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS scan_reports (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                report_id TEXT UNIQUE NOT NULL,
                urls_scanned INTEGER,
                phishing_detected INTEGER,
                false_positives INTEGER,
                scan_duration REAL,
                timestamp TEXT NOT NULL
            )
        ''')
        
        conn.commit()
        conn.close()
    
    def load_malicious_domains(self):
        """Charger les domaines malveillants depuis la base"""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        
        cursor.execute('SELECT domain FROM malicious_domains')
        self.malicious_domains = set(row[0] for row in cursor.fetchall())
        
        # Ajouter quelques domaines d'exemple s'ils n'existent pas
        if not self.malicious_domains:
            example_domains = [
                'phishing-example.com',
                'fake-paypal.com',
                'secure-bank-login.net',
                'verify-account.org'
            ]
            
            for domain in example_domains:
                cursor.execute('''
                    INSERT OR IGNORE INTO malicious_domains 
                    (domain, category, date_added, source)
                    VALUES (?, ?, ?, ?)
                ''', (domain, 'phishing', datetime.now().isoformat(), 'manual'))
            
            conn.commit()
            self.malicious_domains.update(example_domains)
        
        conn.close()
        logger.info(f"Chargé {len(self.malicious_domains)} domaines malveillants")
    
    def load_phishing_patterns(self):
        """Charger les patterns de phishing"""
        self.phishing_patterns = {
            'url_patterns': [
                r'[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}',  # IP address
                r'[a-zA-Z0-9]+-[a-zA-Z0-9]+-[a-zA-Z0-9]+\.(com|net|org)',  # Multiple hyphens
                r'(secure|login|verify|account|update).*\.(tk|ml|ga|cf)',  # Suspicious TLD
                r'[a-zA-Z0-9]{20,}',  # Very long subdomain
                r'[0-9]{4,}',  # Long numbers in domain
            ],
            'content_patterns': [
                r'click\s+here\s+immediately',
                r'verify\s+your\s+account\s+now',
                r'suspended\s+account',
                r'confirm\s+your\s+identity',
                r'urgent\s+action\s+required',
                r'limited\s+time\s+offer',
                r'congratulations.*winner',
                r'claim\s+your\s+prize'
            ]
        }
    
    def analyze_url(self, url: str) -> PhishingResult:
        """Analyser une URL pour détecter le phishing"""
        logger.info(f"Analyse de l'URL: {url}")
        
        # Normaliser l'URL
        if not url.startswith(('http://', 'https://')):
            url = 'https://' + url
        
        # Structures pour stocker les résultats
        indicators = []
        risk_score = 0.0
        
        # Analyser l'URL
        url_analysis = self.analyze_url_structure(url)
        risk_score += url_analysis['score']
        indicators.extend(url_analysis['indicators'])
        
        # Vérifier les certificats SSL
        ssl_info = self.check_ssl_certificate(url)
        risk_score += ssl_info['score']
        indicators.extend(ssl_info['indicators'])
        
        # Analyser le domaine
        domain_info = self.analyze_domain(url)
        risk_score += domain_info['score']
        indicators.extend(domain_info['indicators'])
        
        # Analyser le contenu
        content_analysis = self.analyze_content(url)
        risk_score += content_analysis['score']
        indicators.extend(content_analysis['indicators'])
        
        # Calculer le niveau de risque
        risk_level = self.calculate_risk_level(risk_score)
        is_phishing = risk_level in ['HIGH', 'CRITICAL']
        
        # Créer le résultat
        result = PhishingResult(
            url=url,
            risk_score=risk_score,
            risk_level=risk_level,
            indicators=indicators,
            ssl_info=ssl_info,
            domain_info=domain_info,
            content_analysis=content_analysis,
            timestamp=datetime.now(),
            is_phishing=is_phishing
        )
        
        # Sauvegarder dans la base
        self.save_result(result)
        
        return result
    
    def analyze_url_structure(self, url: str) -> Dict[str, Any]:
        """Analyser la structure de l'URL"""
        parsed = urlparse(url)
        domain = parsed.netloc
        path = parsed.path
        query = parsed.query
        
        indicators = []
        score = 0.0
        
        # Vérifier si c'est une adresse IP
        if re.match(r'^[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}$', domain):
            indicators.append("URL utilise une adresse IP au lieu d'un domaine")
            score += 30.0
        
        # Vérifier la longueur du domaine
        if len(domain) > 50:
            indicators.append("Domaine anormalement long")
            score += 15.0
        
        # Vérifier les sous-domaines multiples
        subdomains = domain.split('.')
        if len(subdomains) > 4:
            indicators.append("Trop de sous-domaines")
            score += 10.0
        
        # Vérifier les tirets multiples
        if domain.count('-') > 2:
            indicators.append("Trop de tirets dans le domaine")
            score += 10.0
        
        # Vérifier les caractères suspects
        if re.search(r'[0-9]{4,}', domain):
            indicators.append("Séquence de chiffres longue dans le domaine")
            score += 15.0
        
        # Vérifier les TLD suspects
        tld = tldextract.extract(url).suffix
        suspicious_tlds = ['tk', 'ml', 'ga', 'cf', 'bit', 'pw']
        if tld in suspicious_tlds:
            indicators.append(f"TLD suspect: {tld}")
            score += 20.0
        
        # Vérifier les paramètres suspects
        if query:
            suspicious_params = ['redirect', 'url', 'goto', 'next', 'continue']
            params = parse_qs(query)
            for param in suspicious_params:
                if param in params:
                    indicators.append(f"Paramètre suspect: {param}")
                    score += 10.0
        
        # Vérifier les mots-clés suspects dans l'URL
        full_url = url.lower()
        for keyword in self.suspicious_keywords:
            if keyword in full_url:
                indicators.append(f"Mot-clé suspect: {keyword}")
                score += 5.0
        
        return {
            'score': score,
            'indicators': indicators,
            'parsed_url': {
                'scheme': parsed.scheme,
                'netloc': parsed.netloc,
                'path': parsed.path,
                'query': parsed.query,
                'fragment': parsed.fragment
            }
        }
    
    def check_ssl_certificate(self, url: str) -> Dict[str, Any]:
        """Vérifier le certificat SSL"""
        parsed = urlparse(url)
        domain = parsed.netloc
        indicators = []
        score = 0.0
        ssl_info = {}
        
        try:
            # Vérifier si HTTPS est utilisé
            if parsed.scheme != 'https':
                indicators.append("Site non sécurisé (pas HTTPS)")
                score += 25.0
                ssl_info['has_ssl'] = False
                return {'score': score, 'indicators': indicators, 'ssl_info': ssl_info}
            
            # Obtenir les informations du certificat
            context = ssl.create_default_context()
            
            with socket.create_connection((domain, 443), timeout=10) as sock:
                with context.wrap_socket(sock, server_hostname=domain) as ssock:
                    cert = ssock.getpeercert()
                    
                    ssl_info.update({
                        'has_ssl': True,
                        'issuer': dict(x[0] for x in cert['issuer']),
                        'subject': dict(x[0] for x in cert['subject']),
                        'version': cert['version'],
                        'serial_number': cert['serialNumber'],
                        'not_before': cert['notBefore'],
                        'not_after': cert['notAfter']
                    })
                    
                    # Vérifier l'expiration
                    not_after = datetime.strptime(cert['notAfter'], '%b %d %H:%M:%S %Y %Z')
                    if not_after < datetime.now():
                        indicators.append("Certificat SSL expiré")
                        score += 30.0
                    elif not_after < datetime.now() + timedelta(days=30):
                        indicators.append("Certificat SSL expire bientôt")
                        score += 10.0
                    
                    # Vérifier l'émetteur
                    issuer = ssl_info['issuer'].get('organizationName', '')
                    trusted_cas = ['Let\'s Encrypt', 'DigiCert', 'Symantec', 'GlobalSign', 'Comodo']
                    if not any(ca in issuer for ca in trusted_cas):
                        indicators.append(f"Autorité de certification non reconnue: {issuer}")
                        score += 15.0
                    
                    # Vérifier la correspondance du domaine
                    cert_domain = ssl_info['subject'].get('commonName', '')
                    if cert_domain and cert_domain != domain:
                        indicators.append("Domaine du certificat ne correspond pas")
                        score += 20.0
        
        except (socket.timeout, socket.error, ssl.SSLError) as e:
            indicators.append(f"Erreur SSL: {str(e)}")
            score += 25.0
            ssl_info['has_ssl'] = False
            ssl_info['error'] = str(e)
        
        return {'score': score, 'indicators': indicators, 'ssl_info': ssl_info}
    
    def analyze_domain(self, url: str) -> Dict[str, Any]:
        """Analyser le domaine"""
        parsed = urlparse(url)
        domain = parsed.netloc
        indicators = []
        score = 0.0
        domain_info = {}
        
        try:
            # Extraire les informations du domaine
            extracted = tldextract.extract(url)
            domain_info.update({
                'subdomain': extracted.subdomain,
                'domain': extracted.domain,
                'suffix': extracted.suffix,
                'full_domain': domain
            })
            
            # Vérifier dans la liste des domaines malveillants
            if domain in self.malicious_domains:
                indicators.append("Domaine connu comme malveillant")
                score += 50.0
            
            # Vérifier la similarité avec des domaines légitimes
            similarity_results = self.check_domain_similarity(domain)
            if similarity_results:
                indicators.extend(similarity_results['indicators'])
                score += similarity_results['score']
                domain_info['similarity_checks'] = similarity_results['details']
            
            # Vérifier les informations WHOIS
            whois_info = self.get_whois_info(domain)
            if whois_info:
                domain_info['whois'] = whois_info
                
                # Vérifier l'âge du domaine
                creation_date = whois_info.get('creation_date')
                if creation_date:
                    if isinstance(creation_date, list):
                        creation_date = creation_date[0]
                    
                    if isinstance(creation_date, datetime):
                        age = (datetime.now() - creation_date).days
                        if age < 30:
                            indicators.append("Domaine très récent (moins de 30 jours)")
                            score += 20.0
                        elif age < 90:
                            indicators.append("Domaine récent (moins de 90 jours)")
                            score += 10.0
                
                # Vérifier les informations de contact
                if not whois_info.get('registrar'):
                    indicators.append("Informations de registrar manquantes")
                    score += 10.0
        
        except Exception as e:
            logger.warning(f"Erreur lors de l'analyse du domaine: {e}")
            domain_info['error'] = str(e)
        
        return {'score': score, 'indicators': indicators, 'domain_info': domain_info}
    
    def check_domain_similarity(self, domain: str) -> Optional[Dict[str, Any]]:
        """Vérifier la similarité avec des domaines légitimes"""
        indicators = []
        score = 0.0
        details = []
        
        for legitimate in self.legitimate_domains:
            similarity = fuzz.ratio(domain, legitimate)
            if similarity > 80 and domain != legitimate:
                indicators.append(f"Domaine similaire à {legitimate} (similarité: {similarity}%)")
                score += 25.0
                details.append({
                    'legitimate_domain': legitimate,
                    'similarity': similarity,
                    'is_suspicious': True
                })
            elif similarity > 60:
                details.append({
                    'legitimate_domain': legitimate,
                    'similarity': similarity,
                    'is_suspicious': False
                })
        
        if indicators:
            return {
                'score': score,
                'indicators': indicators,
                'details': details
            }
        return None
    
    def get_whois_info(self, domain: str) -> Optional[Dict[str, Any]]:
        """Obtenir les informations WHOIS"""
        try:
            w = whois.whois(domain)
            return {
                'registrar': w.registrar,
                'creation_date': w.creation_date,
                'expiration_date': w.expiration_date,
                'registrant_name': w.name,
                'registrant_organization': w.org,
                'registrant_country': w.country,
                'name_servers': w.name_servers
            }
        except Exception as e:
            logger.warning(f"Impossible d'obtenir les informations WHOIS pour {domain}: {e}")
            return None
    
    def analyze_content(self, url: str) -> Dict[str, Any]:
        """Analyser le contenu de la page"""
        indicators = []
        score = 0.0
        content_info = {}
        
        try:
            response = self.session.get(url, timeout=10, verify=False)
            content = response.text
            soup = BeautifulSoup(content, 'html.parser')
            
            content_info.update({
                'status_code': response.status_code,
                'content_length': len(content),
                'title': soup.title.string if soup.title else None,
                'has_forms': bool(soup.find_all('form'))
            })
            
            # Vérifier les redirections
            if len(response.history) > 2:
                indicators.append("Multiples redirections détectées")
                score += 15.0
            
            # Vérifier les formulaires de login
            forms = soup.find_all('form')
            for form in forms:
                inputs = form.find_all('input')
                input_types = [inp.get('type', '').lower() for inp in inputs]
                
                if 'password' in input_types:
                    indicators.append("Formulaire de mot de passe détecté")
                    score += 20.0
                    
                    # Vérifier si le formulaire est soumis en HTTP
                    action = form.get('action', '')
                    if action.startswith('http://'):
                        indicators.append("Formulaire soumis en HTTP non sécurisé")
                        score += 25.0
            
            # Vérifier les patterns de contenu suspects
            content_lower = content.lower()
            for pattern in self.phishing_patterns['content_patterns']:
                if re.search(pattern, content_lower):
                    indicators.append(f"Pattern suspect détecté: {pattern}")
                    score += 10.0
            
            # Vérifier les mots-clés suspects
            for keyword in self.suspicious_keywords:
                if keyword in content_lower:
                    count = content_lower.count(keyword)
                    if count > 3:
                        indicators.append(f"Mot-clé suspect répété: {keyword} ({count} fois)")
                        score += 5.0
            
            # Vérifier les liens externes
            links = soup.find_all('a', href=True)
            external_links = 0
            for link in links:
                href = link['href']
                if href.startswith('http') and urlparse(href).netloc != urlparse(url).netloc:
                    external_links += 1
            
            if external_links > 10:
                indicators.append(f"Beaucoup de liens externes ({external_links})")
                score += 10.0
            
            content_info['external_links_count'] = external_links
            
        except requests.RequestException as e:
            indicators.append(f"Erreur lors de la récupération du contenu: {str(e)}")
            score += 10.0
            content_info['error'] = str(e)
        
        except Exception as e:
            logger.warning(f"Erreur lors de l'analyse du contenu: {e}")
            content_info['error'] = str(e)
        
        return {'score': score, 'indicators': indicators, 'content_info': content_info}
    
    def calculate_risk_level(self, score: float) -> str:
        """Calculer le niveau de risque"""
        if score >= 80:
            return "CRITICAL"
        elif score >= 60:
            return "HIGH"
        elif score >= 40:
            return "MEDIUM"
        elif score >= 20:
            return "LOW"
        else:
            return "SAFE"
    
    def save_result(self, result: PhishingResult):
        """Sauvegarder le résultat dans la base"""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        
        cursor.execute('''
            INSERT INTO phishing_results 
            (url, risk_score, risk_level, indicators, ssl_info, domain_info, content_analysis, timestamp, is_phishing)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        ''', (
            result.url,
            result.risk_score,
            result.risk_level,
            json.dumps(result.indicators),
            json.dumps(result.ssl_info, default=str),
            json.dumps(result.domain_info, default=str),
            json.dumps(result.content_analysis, default=str),
            result.timestamp.isoformat(),
            result.is_phishing
        ))
        
        conn.commit()
        conn.close()
    
    def batch_analyze(self, urls: List[str]) -> List[PhishingResult]:
        """Analyser plusieurs URLs en parallèle"""
        logger.info(f"Analyse de {len(urls)} URLs")
        
        results = []
        threads = []
        
        def analyze_wrapper(url, results_list):
            result = self.analyze_url(url)
            results_list.append(result)
        
        # Limiter à 10 threads maximum
        max_threads = min(10, len(urls))
        
        for i in range(0, len(urls), max_threads):
            batch = urls[i:i+max_threads]
            current_threads = []
            
            for url in batch:
                thread = threading.Thread(target=analyze_wrapper, args=(url, results))
                thread.start()
                current_threads.append(thread)
            
            # Attendre que tous les threads de ce batch se terminent
            for thread in current_threads:
                thread.join()
        
        return results
    
    def get_statistics(self) -> Dict[str, Any]:
        """Obtenir les statistiques"""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        
        # Statistiques générales
        cursor.execute('SELECT COUNT(*) FROM phishing_results')
        total_scans = cursor.fetchone()[0]
        
        cursor.execute('SELECT COUNT(*) FROM phishing_results WHERE is_phishing = 1')
        phishing_detected = cursor.fetchone()[0]
        
        cursor.execute('SELECT AVG(risk_score) FROM phishing_results')
        avg_risk_score = cursor.fetchone()[0] or 0
        
        # Statistiques par niveau de risque
        cursor.execute('''
            SELECT risk_level, COUNT(*) 
            FROM phishing_results 
            GROUP BY risk_level
        ''')
        risk_levels = dict(cursor.fetchall())
        
        # Top des domaines analysés
        cursor.execute('''
            SELECT url, risk_score, risk_level 
            FROM phishing_results 
            ORDER BY risk_score DESC 
            LIMIT 10
        ''')
        top_risky = cursor.fetchall()
        
        conn.close()
        
        return {
            'total_scans': total_scans,
            'phishing_detected': phishing_detected,
            'detection_rate': (phishing_detected / total_scans * 100) if total_scans > 0 else 0,
            'avg_risk_score': avg_risk_score,
            'risk_levels': risk_levels,
            'top_risky_urls': top_risky
        }
    
    def generate_report(self, output_format: str = 'json') -> str:
        """Générer un rapport"""
        stats = self.get_statistics()
        
        if output_format == 'json':
            return json.dumps(stats, indent=2, default=str)
        elif output_format == 'html':
            return self.generate_html_report(stats)
        else:
            return str(stats)
    
    def generate_html_report(self, stats: Dict[str, Any]) -> str:
        """Générer un rapport HTML"""
        html = f"""
        <!DOCTYPE html>
        <html>
        <head>
            <title>Rapport de Détection de Phishing</title>
            <style>
                body {{ font-family: Arial, sans-serif; margin: 20px; }}
                .header {{ background-color: #f44336; color: white; padding: 20px; text-align: center; }}
                .stats {{ display: flex; justify-content: space-around; margin: 20px 0; }}
                .stat-box {{ background-color: #f0f0f0; padding: 20px; border-radius: 5px; text-align: center; }}
                .risk-critical {{ background-color: #ff5722; color: white; }}
                .risk-high {{ background-color: #ff9800; color: white; }}
                .risk-medium {{ background-color: #ffc107; }}
                .risk-low {{ background-color: #8bc34a; }}
                .risk-safe {{ background-color: #4caf50; color: white; }}
                table {{ width: 100%; border-collapse: collapse; margin: 20px 0; }}
                th, td {{ border: 1px solid #ddd; padding: 8px; text-align: left; }}
                th {{ background-color: #f2f2f2; }}
            </style>
        </head>
        <body>
            <div class="header">
                <h1>🎣 Rapport de Détection de Phishing</h1>
                <p>Généré le {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}</p>
            </div>
            
            <div class="stats">
                <div class="stat-box">
                    <h3>Total Scans</h3>
                    <h2>{stats['total_scans']}</h2>
                </div>
                <div class="stat-box">
                    <h3>Phishing Détecté</h3>
                    <h2>{stats['phishing_detected']}</h2>
                </div>
                <div class="stat-box">
                    <h3>Taux de Détection</h3>
                    <h2>{stats['detection_rate']:.1f}%</h2>
                </div>
                <div class="stat-box">
                    <h3>Score Moyen</h3>
                    <h2>{stats['avg_risk_score']:.1f}</h2>
                </div>
            </div>
            
            <h2>Répartition par Niveau de Risque</h2>
            <div class="stats">
        """
        
        for level, count in stats['risk_levels'].items():
            html += f'<div class="stat-box risk-{level.lower()}"><h3>{level}</h3><h2>{count}</h2></div>'
        
        html += """
            </div>
            
            <h2>Top 10 des URLs les plus Risquées</h2>
            <table>
                <tr>
                    <th>URL</th>
                    <th>Score de Risque</th>
                    <th>Niveau</th>
                </tr>
        """
        
        for url, score, level in stats['top_risky_urls']:
            html += f"<tr><td>{url}</td><td>{score:.1f}</td><td class='risk-{level.lower()}'>{level}</td></tr>"
        
        html += """
            </table>
        </body>
        </html>
        """
        
        return html

def print_result(result: PhishingResult, detailed: bool = False):
    """Afficher le résultat de manière formatée"""
    # Couleurs selon le niveau de risque
    colors = {
        'SAFE': Fore.GREEN,
        'LOW': Fore.YELLOW,
        'MEDIUM': Fore.YELLOW,
        'HIGH': Fore.RED,
        'CRITICAL': Fore.RED + Style.BRIGHT
    }
    
    color = colors.get(result.risk_level, Fore.WHITE)
    
    print(f"\n{color}{'='*80}{Style.RESET_ALL}")
    print(f"{color}🎣 ANALYSE DE PHISHING{Style.RESET_ALL}")
    print(f"{color}{'='*80}{Style.RESET_ALL}")
    
    print(f"📋 URL: {result.url}")
    print(f"🎯 Score de risque: {color}{result.risk_score:.1f}/100{Style.RESET_ALL}")
    print(f"⚠️  Niveau: {color}{result.risk_level}{Style.RESET_ALL}")
    print(f"🔍 Phishing détecté: {color}{'OUI' if result.is_phishing else 'NON'}{Style.RESET_ALL}")
    print(f"⏰ Analysé le: {result.timestamp.strftime('%Y-%m-%d %H:%M:%S')}")
    
    if result.indicators:
        print(f"\n{Fore.CYAN}🚨 INDICATEURS DÉTECTÉS:{Style.RESET_ALL}")
        for i, indicator in enumerate(result.indicators, 1):
            print(f"  {i}. {indicator}")
    
    if detailed:
        print(f"\n{Fore.CYAN}🔒 INFORMATIONS SSL:{Style.RESET_ALL}")
        ssl_info = result.ssl_info.get('ssl_info', {})
        print(f"  SSL actif: {'✅' if ssl_info.get('has_ssl') else '❌'}")
        if 'issuer' in ssl_info:
            print(f"  Émetteur: {ssl_info['issuer'].get('organizationName', 'N/A')}")
        if 'not_after' in ssl_info:
            print(f"  Expire le: {ssl_info['not_after']}")
        
        print(f"\n{Fore.CYAN}🌐 INFORMATIONS DOMAINE:{Style.RESET_ALL}")
        domain_info = result.domain_info.get('domain_info', {})
        print(f"  Domaine: {domain_info.get('domain', 'N/A')}")
        print(f"  TLD: {domain_info.get('suffix', 'N/A')}")
        
        whois_info = domain_info.get('whois', {})
        if whois_info:
            print(f"  Registrar: {whois_info.get('registrar', 'N/A')}")
            creation_date = whois_info.get('creation_date')
            if creation_date:
                if isinstance(creation_date, list):
                    creation_date = creation_date[0]
                print(f"  Créé le: {creation_date}")
        
        print(f"\n{Fore.CYAN}📄 ANALYSE CONTENU:{Style.RESET_ALL}")
        content_info = result.content_analysis.get('content_info', {})
        print(f"  Code de statut: {content_info.get('status_code', 'N/A')}")
        print(f"  Taille: {content_info.get('content_length', 0)} octets")
        print(f"  Titre: {content_info.get('title', 'N/A')}")
        print(f"  Formulaires: {'✅' if content_info.get('has_forms') else '❌'}")
        print(f"  Liens externes: {content_info.get('external_links_count', 0)}")

def main():
    """Fonction principale"""
    parser = argparse.ArgumentParser(description='🎣 Détecteur de Phishing')
    parser.add_argument('--url', '-u', help='URL à analyser')
    parser.add_argument('--file', '-f', help='Fichier contenant les URLs à analyser')
    parser.add_argument('--batch', '-b', nargs='+', help='Liste d\'URLs à analyser')
    parser.add_argument('--detailed', '-d', action='store_true', help='Affichage détaillé')
    parser.add_argument('--output', '-o', help='Fichier de sortie pour le rapport')
    parser.add_argument('--format', choices=['json', 'html'], default='json', help='Format du rapport')
    parser.add_argument('--stats', '-s', action='store_true', help='Afficher les statistiques')
    parser.add_argument('--db', default='phishing_detection.db', help='Chemin de la base de données')
    parser.add_argument('--add-malicious', help='Ajouter un domaine malveillant')
    parser.add_argument('--web', action='store_true', help='Lancer l\'interface web')
    
    args = parser.parse_args()
    
    # Initialiser le détecteur
    detector = PhishingDetector(args.db)
    
    # Ajouter un domaine malveillant
    if args.add_malicious:
        conn = sqlite3.connect(args.db)
        cursor = conn.cursor()
        cursor.execute('''
            INSERT OR IGNORE INTO malicious_domains 
            (domain, category, date_added, source)
            VALUES (?, ?, ?, ?)
        ''', (args.add_malicious, 'manual', datetime.now().isoformat(), 'user'))
        conn.commit()
        conn.close()
        print(f"✅ Domaine ajouté: {args.add_malicious}")
        return
    
    # Lancer l'interface web
    if args.web:
        from flask import Flask, render_template_string, request, jsonify
        app = Flask(__name__)
        
        @app.route('/')
        def index():
            return render_template_string('''
            <!DOCTYPE html>
            <html>
            <head>
                <title>Détecteur de Phishing</title>
                <style>
                    body { font-family: Arial, sans-serif; margin: 20px; }
                    .container { max-width: 800px; margin: 0 auto; }
                    input[type="text"] { width: 60%; padding: 10px; margin: 10px; }
                    button { padding: 10px 20px; margin: 10px; }
                    .result { margin: 20px 0; padding: 20px; border: 1px solid #ddd; }
                    .safe { background-color: #d4edda; }
                    .low { background-color: #fff3cd; }
                    .medium { background-color: #ffeaa7; }
                    .high { background-color: #f8d7da; }
                    .critical { background-color: #f5c6cb; }
                </style>
            </head>
            <body>
                <div class="container">
                    <h1>🎣 Détecteur de Phishing</h1>
                    <form id="analyzeForm">
                        <input type="text" id="url" placeholder="Entrez l'URL à analyser" required>
                        <button type="submit">Analyser</button>
                    </form>
                    <div id="result"></div>
                </div>
                
                <script>
                document.getElementById('analyzeForm').onsubmit = function(e) {
                    e.preventDefault();
                    const url = document.getElementById('url').value;
                    
                    fetch('/analyze', {
                        method: 'POST',
                        headers: {'Content-Type': 'application/json'},
                        body: JSON.stringify({url: url})
                    })
                    .then(response => response.json())
                    .then(data => {
                        const resultDiv = document.getElementById('result');
                        resultDiv.innerHTML = `
                            <div class="result ${data.risk_level.toLowerCase()}">
                                <h3>Résultat pour: ${data.url}</h3>
                                <p><strong>Score:</strong> ${data.risk_score}/100</p>
                                <p><strong>Niveau:</strong> ${data.risk_level}</p>
                                <p><strong>Phishing:</strong> ${data.is_phishing ? 'OUI' : 'NON'}</p>
                                <h4>Indicateurs:</h4>
                                <ul>
                                    ${data.indicators.map(ind => `<li>${ind}</li>`).join('')}
                                </ul>
                            </div>
                        `;
                    });
                };
                </script>
            </body>
            </html>
            ''')
        
        @app.route('/analyze', methods=['POST'])
        def analyze():
            url = request.json['url']
            result = detector.analyze_url(url)
            return jsonify({
                'url': result.url,
                'risk_score': result.risk_score,
                'risk_level': result.risk_level,
                'indicators': result.indicators,
                'is_phishing': result.is_phishing
            })
        
        print("🌐 Interface web lancée sur http://localhost:5000")
        app.run(debug=True)
        return
    
    # Afficher les statistiques
    if args.stats:
        stats = detector.get_statistics()
        print(f"\n{Fore.CYAN}📊 STATISTIQUES{Style.RESET_ALL}")
        print(f"Total des scans: {stats['total_scans']}")
        print(f"Phishing détecté: {stats['phishing_detected']}")
        print(f"Taux de détection: {stats['detection_rate']:.1f}%")
        print(f"Score moyen: {stats['avg_risk_score']:.1f}")
        
        print(f"\n{Fore.CYAN}📈 RÉPARTITION PAR NIVEAU:{Style.RESET_ALL}")
        for level, count in stats['risk_levels'].items():
            print(f"  {level}: {count}")
        
        return
    
    # Analyser une URL unique
    if args.url:
        result = detector.analyze_url(args.url)
        print_result(result, args.detailed)
        
        if args.output:
            report = detector.generate_report(args.format)
            with open(args.output, 'w') as f:
                f.write(report)
            print(f"✅ Rapport sauvegardé: {args.output}")
        
        return
    
    # Analyser un fichier d'URLs
    if args.file:
        if not os.path.exists(args.file):
            print(f"❌ Fichier non trouvé: {args.file}")
            return
        
        with open(args.file, 'r') as f:
            urls = [line.strip() for line in f if line.strip()]
        
        results = detector.batch_analyze(urls)
        
        for result in results:
            print_result(result, args.detailed)
        
        print(f"\n✅ Analyse terminée: {len(results)} URLs analysées")
        return
    
    # Analyser une liste d'URLs
    if args.batch:
        results = detector.batch_analyze(args.batch)
        
        for result in results:
            print_result(result, args.detailed)
        
        print(f"\n✅ Analyse terminée: {len(results)} URLs analysées")
        return
    
    # Afficher l'aide si aucune option
    parser.print_help()

if __name__ == '__main__':
    main()