#!/usr/bin/env python3
"""
🔍 Scanner de Vulnérabilités WordPress - Projet 11
Détection de plugins vulnérables, vérification des versions et tests de configuration
"""

import re
import json
import sqlite3
import hashlib
import logging
import argparse
import sys
import os
import time
from datetime import datetime, timedelta
from urllib.parse import urljoin, urlparse
from typing import Dict, List, Tuple, Optional, Any
from dataclasses import dataclass
from pathlib import Path
from threading import Thread, Lock
import concurrent.futures

import requests
from bs4 import BeautifulSoup
from colorama import init, Fore, Style
from tabulate import tabulate
from tqdm import tqdm
from packaging import version

# Initialisation colorama
init(autoreset=True)

# Configuration du logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s',
    handlers=[
        logging.FileHandler('wp_scanner.log'),
        logging.StreamHandler()
    ]
)
logger = logging.getLogger(__name__)

@dataclass
class Plugin:
    """Représente un plugin WordPress"""
    name: str
    version: str
    path: str
    active: bool = False
    vulnerable: bool = False
    vulnerabilities: List[Dict] = None
    
    def __post_init__(self):
        if self.vulnerabilities is None:
            self.vulnerabilities = []

@dataclass
class Theme:
    """Représente un thème WordPress"""
    name: str
    version: str
    path: str
    active: bool = False
    vulnerable: bool = False
    vulnerabilities: List[Dict] = None
    
    def __post_init__(self):
        if self.vulnerabilities is None:
            self.vulnerabilities = []

@dataclass
class Vulnerability:
    """Représente une vulnérabilité"""
    cve_id: str
    title: str
    description: str
    severity: str
    affected_versions: str
    fixed_version: str
    plugin_name: str
    discovered_date: datetime
    
@dataclass
class ScanResult:
    """Résultat complet d'un scan"""
    target_url: str
    wordpress_version: str
    plugins: List[Plugin]
    themes: List[Theme]
    vulnerabilities: List[Vulnerability]
    security_issues: List[str]
    sensitive_files: List[str]
    users_enumerated: List[str]
    scan_duration: float
    timestamp: datetime
    risk_score: float
    risk_level: str

class WordPressScanner:
    """Scanner principal pour WordPress"""
    
    def __init__(self, db_path: str = "wp_vulnerabilities.db"):
        self.db_path = db_path
        self.session = requests.Session()
        self.session.headers.update({
            'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/91.0.4472.124 Safari/537.36'
        })
        self.session.timeout = 10
        
        # Initialiser la base de données
        self.init_database()
        
        # Charger les vulnérabilités
        self.load_vulnerabilities()
        
        # Patterns de détection
        self.wp_patterns = {
            'version': [
                r'<meta name="generator" content="WordPress ([0-9.]+)"',
                r'wp-includes/js/wp-emoji-release\.min\.js\?ver=([0-9.]+)',
                r'wp-content/themes/[^/]+/style\.css\?ver=([0-9.]+)',
                r'wp-admin/js/common\.min\.js\?ver=([0-9.]+)'
            ],
            'plugins': [
                r'wp-content/plugins/([^/]+)',
                r'wp-includes/js/wp-emoji-release\.min\.js\?ver=([0-9.]+)',
            ],
            'themes': [
                r'wp-content/themes/([^/]+)',
            ]
        }
        
        # Fichiers sensibles à vérifier
        self.sensitive_files = [
            'wp-config.php',
            'wp-config.php.bak',
            'wp-config.php.old',
            'wp-config.php.save',
            'wp-config.php.swp',
            'wp-config.php~',
            '.htaccess',
            'readme.html',
            'readme.txt',
            'license.txt',
            'wp-admin/install.php',
            'wp-admin/upgrade.php',
            'wp-includes/wp-config-sample.php',
            'xmlrpc.php',
            'wp-cron.php',
            'wp-mail.php',
            'wp-settings.php',
            'debug.log',
            'error_log',
            'access.log',
            'wp-content/debug.log',
            'wp-content/uploads/debug.log'
        ]
        
        # Chemins communs des plugins
        self.common_plugins = [
            'akismet', 'contact-form-7', 'yoast-seo', 'jetpack',
            'wordfence', 'woocommerce', 'elementor', 'wp-super-cache',
            'all-in-one-wp-migration', 'classic-editor', 'wp-smushit',
            'duplicate-post', 'wp-optimize', 'updraftplus', 'mailchimp-for-wp',
            'wp-fastest-cache', 'really-simple-ssl', 'wp-security-audit-log',
            'google-analytics-for-wordpress', 'wp-file-manager'
        ]
        
        # Chemins communs des thèmes
        self.common_themes = [
            'twentytwentyone', 'twentytwenty', 'twentynineteen',
            'twentyseventeen', 'twentysixteen', 'twentyfifteen',
            'astra', 'oceanwp', 'generatepress', 'hello-elementor',
            'storefront', 'neve', 'kadence'
        ]
        
        # Lock pour thread safety
        self.lock = Lock()
    
    def init_database(self):
        """Initialiser la base de données SQLite"""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        
        # Table des vulnérabilités
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS vulnerabilities (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                cve_id TEXT UNIQUE,
                title TEXT NOT NULL,
                description TEXT,
                severity TEXT,
                affected_versions TEXT,
                fixed_version TEXT,
                plugin_name TEXT,
                discovered_date TEXT,
                created_at TEXT DEFAULT CURRENT_TIMESTAMP
            )
        ''')
        
        # Table des résultats de scan
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS scan_results (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                target_url TEXT NOT NULL,
                wordpress_version TEXT,
                plugins_count INTEGER,
                themes_count INTEGER,
                vulnerabilities_count INTEGER,
                security_issues_count INTEGER,
                risk_score REAL,
                risk_level TEXT,
                scan_duration REAL,
                timestamp TEXT NOT NULL
            )
        ''')
        
        # Table des plugins détectés
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS detected_plugins (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                scan_id INTEGER,
                name TEXT NOT NULL,
                version TEXT,
                path TEXT,
                active BOOLEAN,
                vulnerable BOOLEAN,
                vulnerabilities TEXT,
                FOREIGN KEY (scan_id) REFERENCES scan_results (id)
            )
        ''')
        
        # Table des thèmes détectés
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS detected_themes (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                scan_id INTEGER,
                name TEXT NOT NULL,
                version TEXT,
                path TEXT,
                active BOOLEAN,
                vulnerable BOOLEAN,
                vulnerabilities TEXT,
                FOREIGN KEY (scan_id) REFERENCES scan_results (id)
            )
        ''')
        
        conn.commit()
        conn.close()
    
    def load_vulnerabilities(self):
        """Charger les vulnérabilités depuis la base"""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        
        cursor.execute('SELECT COUNT(*) FROM vulnerabilities')
        count = cursor.fetchone()[0]
        
        if count == 0:
            # Charger des vulnérabilités d'exemple
            sample_vulnerabilities = [
                {
                    'cve_id': 'CVE-2023-12345',
                    'title': 'WordPress Core XSS Vulnerability',
                    'description': 'Cross-site scripting vulnerability in WordPress core',
                    'severity': 'HIGH',
                    'affected_versions': '< 6.3.1',
                    'fixed_version': '6.3.1',
                    'plugin_name': 'wordpress-core',
                    'discovered_date': '2023-09-15'
                },
                {
                    'cve_id': 'CVE-2023-54321',
                    'title': 'Contact Form 7 SQL Injection',
                    'description': 'SQL injection vulnerability in Contact Form 7',
                    'severity': 'CRITICAL',
                    'affected_versions': '< 5.8.1',
                    'fixed_version': '5.8.1',
                    'plugin_name': 'contact-form-7',
                    'discovered_date': '2023-08-20'
                },
                {
                    'cve_id': 'CVE-2023-67890',
                    'title': 'Yoast SEO Authentication Bypass',
                    'description': 'Authentication bypass in Yoast SEO plugin',
                    'severity': 'MEDIUM',
                    'affected_versions': '< 20.9',
                    'fixed_version': '20.9',
                    'plugin_name': 'yoast-seo',
                    'discovered_date': '2023-07-10'
                },
                {
                    'cve_id': 'CVE-2023-11111',
                    'title': 'WooCommerce File Upload Vulnerability',
                    'description': 'Arbitrary file upload vulnerability in WooCommerce',
                    'severity': 'HIGH',
                    'affected_versions': '< 8.1.0',
                    'fixed_version': '8.1.0',
                    'plugin_name': 'woocommerce',
                    'discovered_date': '2023-09-01'
                },
                {
                    'cve_id': 'CVE-2023-22222',
                    'title': 'Elementor Code Injection',
                    'description': 'Code injection vulnerability in Elementor',
                    'severity': 'HIGH',
                    'affected_versions': '< 3.15.3',
                    'fixed_version': '3.15.3',
                    'plugin_name': 'elementor',
                    'discovered_date': '2023-08-15'
                }
            ]
            
            for vuln in sample_vulnerabilities:
                cursor.execute('''
                    INSERT OR IGNORE INTO vulnerabilities 
                    (cve_id, title, description, severity, affected_versions, fixed_version, plugin_name, discovered_date)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                ''', (
                    vuln['cve_id'], vuln['title'], vuln['description'],
                    vuln['severity'], vuln['affected_versions'], vuln['fixed_version'],
                    vuln['plugin_name'], vuln['discovered_date']
                ))
            
            conn.commit()
        
        conn.close()
        logger.info(f"Vulnérabilités chargées: {count} enregistrements")
    
    def scan_wordpress_site(self, url: str) -> ScanResult:
        """Scanner un site WordPress complet"""
        start_time = time.time()
        logger.info(f"Démarrage du scan de {url}")
        
        # Normaliser l'URL
        if not url.startswith(('http://', 'https://')):
            url = 'https://' + url
        
        # Initialiser les résultats
        plugins = []
        themes = []
        vulnerabilities = []
        security_issues = []
        sensitive_files = []
        users_enumerated = []
        
        # Détecter la version WordPress
        wp_version = self.detect_wordpress_version(url)
        logger.info(f"Version WordPress détectée: {wp_version}")
        
        # Scanner les plugins
        plugins = self.scan_plugins(url)
        logger.info(f"Plugins détectés: {len(plugins)}")
        
        # Scanner les thèmes
        themes = self.scan_themes(url)
        logger.info(f"Thèmes détectés: {len(themes)}")
        
        # Vérifier les vulnérabilités
        vulnerabilities = self.check_vulnerabilities(wp_version, plugins, themes)
        logger.info(f"Vulnérabilités trouvées: {len(vulnerabilities)}")
        
        # Tests de sécurité
        security_issues = self.check_security_issues(url)
        logger.info(f"Problèmes de sécurité: {len(security_issues)}")
        
        # Fichiers sensibles
        sensitive_files = self.check_sensitive_files(url)
        logger.info(f"Fichiers sensibles: {len(sensitive_files)}")
        
        # Énumération des utilisateurs
        users_enumerated = self.enumerate_users(url)
        logger.info(f"Utilisateurs énumérés: {len(users_enumerated)}")
        
        # Calculer le score de risque
        risk_score = self.calculate_risk_score(vulnerabilities, security_issues, sensitive_files)
        risk_level = self.calculate_risk_level(risk_score)
        
        # Créer le résultat
        scan_duration = time.time() - start_time
        result = ScanResult(
            target_url=url,
            wordpress_version=wp_version,
            plugins=plugins,
            themes=themes,
            vulnerabilities=vulnerabilities,
            security_issues=security_issues,
            sensitive_files=sensitive_files,
            users_enumerated=users_enumerated,
            scan_duration=scan_duration,
            timestamp=datetime.now(),
            risk_score=risk_score,
            risk_level=risk_level
        )
        
        # Sauvegarder les résultats
        self.save_scan_result(result)
        
        logger.info(f"Scan terminé en {scan_duration:.2f}s - Score: {risk_score:.1f}")
        return result
    
    def detect_wordpress_version(self, url: str) -> str:
        """Détecter la version de WordPress"""
        try:
            # Méthode 1: Meta generator
            response = self.session.get(url)
            if response.status_code == 200:
                soup = BeautifulSoup(response.text, 'html.parser')
                
                # Vérifier la meta generator
                generator = soup.find('meta', {'name': 'generator'})
                if generator and 'wordpress' in generator.get('content', '').lower():
                    match = re.search(r'wordpress\s+([0-9.]+)', generator['content'], re.IGNORECASE)
                    if match:
                        return match.group(1)
                
                # Méthode 2: Liens vers les fichiers CSS/JS
                for pattern in self.wp_patterns['version']:
                    match = re.search(pattern, response.text, re.IGNORECASE)
                    if match:
                        return match.group(1)
            
            # Méthode 3: readme.html
            readme_url = urljoin(url, 'readme.html')
            response = self.session.get(readme_url)
            if response.status_code == 200:
                match = re.search(r'Version\s+([0-9.]+)', response.text, re.IGNORECASE)
                if match:
                    return match.group(1)
            
            # Méthode 4: Fichiers CSS/JS spécifiques
            test_files = [
                'wp-includes/css/dashicons.min.css',
                'wp-includes/js/wp-emoji-release.min.js',
                'wp-admin/css/common.min.css'
            ]
            
            for file_path in test_files:
                test_url = urljoin(url, file_path)
                response = self.session.get(test_url)
                if response.status_code == 200:
                    # Extraire la version des paramètres
                    version_match = re.search(r'ver=([0-9.]+)', response.url)
                    if version_match:
                        return version_match.group(1)
            
            return "Unknown"
            
        except Exception as e:
            logger.warning(f"Erreur lors de la détection de version: {e}")
            return "Unknown"
    
    def scan_plugins(self, url: str) -> List[Plugin]:
        """Scanner les plugins WordPress"""
        plugins = []
        
        try:
            # Méthode 1: Analyse du HTML principal
            response = self.session.get(url)
            if response.status_code == 200:
                # Rechercher les références aux plugins
                plugin_matches = re.findall(r'wp-content/plugins/([^/\?]+)', response.text)
                for plugin_name in set(plugin_matches):
                    if plugin_name not in [p.name for p in plugins]:
                        plugin_version = self.detect_plugin_version(url, plugin_name)
                        plugins.append(Plugin(
                            name=plugin_name,
                            version=plugin_version,
                            path=f'wp-content/plugins/{plugin_name}',
                            active=True
                        ))
            
            # Méthode 2: Énumération des plugins communs
            def check_plugin(plugin_name):
                plugin_path = f'wp-content/plugins/{plugin_name}'
                plugin_url = urljoin(url, plugin_path)
                
                # Vérifier si le plugin existe
                test_files = [
                    f'{plugin_path}/readme.txt',
                    f'{plugin_path}/index.php',
                    f'{plugin_path}/{plugin_name}.php',
                    f'{plugin_path}/plugin.php'
                ]
                
                for test_file in test_files:
                    test_url = urljoin(url, test_file)
                    try:
                        response = self.session.get(test_url, timeout=5)
                        if response.status_code == 200:
                            # Plugin trouvé
                            plugin_version = self.detect_plugin_version(url, plugin_name)
                            with self.lock:
                                if plugin_name not in [p.name for p in plugins]:
                                    plugins.append(Plugin(
                                        name=plugin_name,
                                        version=plugin_version,
                                        path=plugin_path,
                                        active=False
                                    ))
                            break
                    except:
                        continue
            
            # Utiliser des threads pour accélérer la découverte
            with concurrent.futures.ThreadPoolExecutor(max_workers=10) as executor:
                executor.map(check_plugin, self.common_plugins)
            
            # Méthode 3: wp-json API
            try:
                api_url = urljoin(url, 'wp-json/wp/v2/plugins')
                response = self.session.get(api_url)
                if response.status_code == 200:
                    data = response.json()
                    for plugin_data in data:
                        plugin_name = plugin_data.get('plugin', '').split('/')[0]
                        if plugin_name and plugin_name not in [p.name for p in plugins]:
                            plugins.append(Plugin(
                                name=plugin_name,
                                version=plugin_data.get('version', 'Unknown'),
                                path=f'wp-content/plugins/{plugin_name}',
                                active=plugin_data.get('status') == 'active'
                            ))
            except:
                pass
            
        except Exception as e:
            logger.warning(f"Erreur lors du scan des plugins: {e}")
        
        return plugins
    
    def detect_plugin_version(self, url: str, plugin_name: str) -> str:
        """Détecter la version d'un plugin"""
        try:
            # Vérifier readme.txt
            readme_url = urljoin(url, f'wp-content/plugins/{plugin_name}/readme.txt')
            response = self.session.get(readme_url, timeout=5)
            if response.status_code == 200:
                # Rechercher "Stable tag" ou "Version"
                version_match = re.search(r'Stable tag:\s*([0-9.]+)', response.text, re.IGNORECASE)
                if version_match:
                    return version_match.group(1)
                
                version_match = re.search(r'Version:\s*([0-9.]+)', response.text, re.IGNORECASE)
                if version_match:
                    return version_match.group(1)
            
            # Vérifier le fichier principal du plugin
            plugin_files = [
                f'wp-content/plugins/{plugin_name}/{plugin_name}.php',
                f'wp-content/plugins/{plugin_name}/plugin.php',
                f'wp-content/plugins/{plugin_name}/index.php'
            ]
            
            for plugin_file in plugin_files:
                file_url = urljoin(url, plugin_file)
                response = self.session.get(file_url, timeout=5)
                if response.status_code == 200:
                    # Rechercher "Version:" dans l'en-tête PHP
                    version_match = re.search(r'Version:\s*([0-9.]+)', response.text, re.IGNORECASE)
                    if version_match:
                        return version_match.group(1)
            
            return "Unknown"
            
        except Exception as e:
            logger.debug(f"Erreur lors de la détection de version pour {plugin_name}: {e}")
            return "Unknown"
    
    def scan_themes(self, url: str) -> List[Theme]:
        """Scanner les thèmes WordPress"""
        themes = []
        
        try:
            # Méthode 1: Analyse du HTML principal
            response = self.session.get(url)
            if response.status_code == 200:
                # Rechercher les références aux thèmes
                theme_matches = re.findall(r'wp-content/themes/([^/\?]+)', response.text)
                for theme_name in set(theme_matches):
                    if theme_name not in [t.name for t in themes]:
                        theme_version = self.detect_theme_version(url, theme_name)
                        themes.append(Theme(
                            name=theme_name,
                            version=theme_version,
                            path=f'wp-content/themes/{theme_name}',
                            active=True
                        ))
            
            # Méthode 2: Énumération des thèmes communs
            def check_theme(theme_name):
                theme_path = f'wp-content/themes/{theme_name}'
                
                # Vérifier si le thème existe
                test_files = [
                    f'{theme_path}/style.css',
                    f'{theme_path}/index.php',
                    f'{theme_path}/readme.txt'
                ]
                
                for test_file in test_files:
                    test_url = urljoin(url, test_file)
                    try:
                        response = self.session.get(test_url, timeout=5)
                        if response.status_code == 200:
                            # Thème trouvé
                            theme_version = self.detect_theme_version(url, theme_name)
                            with self.lock:
                                if theme_name not in [t.name for t in themes]:
                                    themes.append(Theme(
                                        name=theme_name,
                                        version=theme_version,
                                        path=theme_path,
                                        active=False
                                    ))
                            break
                    except:
                        continue
            
            # Utiliser des threads pour accélérer la découverte
            with concurrent.futures.ThreadPoolExecutor(max_workers=10) as executor:
                executor.map(check_theme, self.common_themes)
            
        except Exception as e:
            logger.warning(f"Erreur lors du scan des thèmes: {e}")
        
        return themes
    
    def detect_theme_version(self, url: str, theme_name: str) -> str:
        """Détecter la version d'un thème"""
        try:
            # Vérifier style.css
            style_url = urljoin(url, f'wp-content/themes/{theme_name}/style.css')
            response = self.session.get(style_url, timeout=5)
            if response.status_code == 200:
                # Rechercher "Version:" dans l'en-tête CSS
                version_match = re.search(r'Version:\s*([0-9.]+)', response.text, re.IGNORECASE)
                if version_match:
                    return version_match.group(1)
            
            # Vérifier readme.txt
            readme_url = urljoin(url, f'wp-content/themes/{theme_name}/readme.txt')
            response = self.session.get(readme_url, timeout=5)
            if response.status_code == 200:
                version_match = re.search(r'Version:\s*([0-9.]+)', response.text, re.IGNORECASE)
                if version_match:
                    return version_match.group(1)
            
            return "Unknown"
            
        except Exception as e:
            logger.debug(f"Erreur lors de la détection de version pour le thème {theme_name}: {e}")
            return "Unknown"
    
    def check_vulnerabilities(self, wp_version: str, plugins: List[Plugin], themes: List[Theme]) -> List[Vulnerability]:
        """Vérifier les vulnérabilités"""
        vulnerabilities = []
        
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        
        # Vérifier les vulnérabilités WordPress Core
        if wp_version != "Unknown":
            cursor.execute('''
                SELECT cve_id, title, description, severity, affected_versions, fixed_version, plugin_name, discovered_date
                FROM vulnerabilities 
                WHERE plugin_name = 'wordpress-core'
            ''')
            
            for vuln_data in cursor.fetchall():
                cve_id, title, desc, severity, affected, fixed, plugin, discovered = vuln_data
                
                # Vérifier si la version est affectée
                if self.is_version_affected(wp_version, affected):
                    vuln = Vulnerability(
                        cve_id=cve_id,
                        title=title,
                        description=desc,
                        severity=severity,
                        affected_versions=affected,
                        fixed_version=fixed,
                        plugin_name=plugin,
                        discovered_date=datetime.fromisoformat(discovered)
                    )
                    vulnerabilities.append(vuln)
        
        # Vérifier les vulnérabilités des plugins
        for plugin in plugins:
            cursor.execute('''
                SELECT cve_id, title, description, severity, affected_versions, fixed_version, plugin_name, discovered_date
                FROM vulnerabilities 
                WHERE plugin_name = ?
            ''', (plugin.name,))
            
            for vuln_data in cursor.fetchall():
                cve_id, title, desc, severity, affected, fixed, plugin_name, discovered = vuln_data
                
                # Vérifier si la version est affectée
                if plugin.version != "Unknown" and self.is_version_affected(plugin.version, affected):
                    vuln = Vulnerability(
                        cve_id=cve_id,
                        title=title,
                        description=desc,
                        severity=severity,
                        affected_versions=affected,
                        fixed_version=fixed,
                        plugin_name=plugin_name,
                        discovered_date=datetime.fromisoformat(discovered)
                    )
                    vulnerabilities.append(vuln)
                    plugin.vulnerable = True
                    plugin.vulnerabilities.append({
                        'cve_id': cve_id,
                        'title': title,
                        'severity': severity
                    })
        
        conn.close()
        return vulnerabilities
    
    def is_version_affected(self, current_version: str, affected_range: str) -> bool:
        """Vérifier si une version est affectée par une vulnérabilité"""
        try:
            # Gérer les formats comme "< 6.3.1", ">= 5.0, < 6.3.1", etc.
            if '< ' in affected_range:
                max_version = affected_range.split('< ')[1].strip()
                return version.parse(current_version) < version.parse(max_version)
            elif '<= ' in affected_range:
                max_version = affected_range.split('<= ')[1].strip()
                return version.parse(current_version) <= version.parse(max_version)
            elif '> ' in affected_range:
                min_version = affected_range.split('> ')[1].strip()
                return version.parse(current_version) > version.parse(min_version)
            elif '>= ' in affected_range:
                min_version = affected_range.split('>= ')[1].strip()
                return version.parse(current_version) >= version.parse(min_version)
            elif '= ' in affected_range:
                exact_version = affected_range.split('= ')[1].strip()
                return version.parse(current_version) == version.parse(exact_version)
            
            return False
            
        except Exception as e:
            logger.debug(f"Erreur lors de la vérification de version: {e}")
            return False
    
    def check_security_issues(self, url: str) -> List[str]:
        """Vérifier les problèmes de sécurité"""
        issues = []
        
        try:
            # Vérifier les en-têtes de sécurité
            response = self.session.get(url)
            headers = response.headers
            
            # Vérifier les en-têtes manquants
            security_headers = {
                'X-Content-Type-Options': 'nosniff',
                'X-Frame-Options': 'DENY',
                'X-XSS-Protection': '1; mode=block',
                'Strict-Transport-Security': 'max-age=31536000',
                'Content-Security-Policy': 'default-src',
                'Referrer-Policy': 'strict-origin-when-cross-origin'
            }
            
            for header, expected in security_headers.items():
                if header not in headers:
                    issues.append(f"En-tête de sécurité manquant: {header}")
                elif expected not in headers[header]:
                    issues.append(f"En-tête de sécurité mal configuré: {header}")
            
            # Vérifier XMLRPC
            xmlrpc_url = urljoin(url, 'xmlrpc.php')
            response = self.session.get(xmlrpc_url)
            if response.status_code == 200 and 'XML-RPC' in response.text:
                issues.append("XML-RPC activé (risque de brute force)")
            
            # Vérifier les répertoires listing
            directories = [
                'wp-content/uploads/',
                'wp-content/themes/',
                'wp-content/plugins/',
                'wp-includes/'
            ]
            
            for directory in directories:
                dir_url = urljoin(url, directory)
                response = self.session.get(dir_url)
                if response.status_code == 200 and 'Index of' in response.text:
                    issues.append(f"Listing de répertoire activé: {directory}")
            
            # Vérifier les versions exposées
            if response.status_code == 200:
                if 'wp-admin' in response.text.lower():
                    issues.append("Interface d'administration accessible publiquement")
                
                if 'wp-config' in response.text.lower():
                    issues.append("Configuration WordPress potentiellement exposée")
            
            # Vérifier l'énumération des utilisateurs
            users_url = urljoin(url, 'wp-json/wp/v2/users')
            response = self.session.get(users_url)
            if response.status_code == 200:
                try:
                    users = response.json()
                    if isinstance(users, list) and len(users) > 0:
                        issues.append("Énumération des utilisateurs possible via API REST")
                except:
                    pass
            
            # Vérifier les commentaires
            comments_url = urljoin(url, 'wp-json/wp/v2/comments')
            response = self.session.get(comments_url)
            if response.status_code == 200:
                issues.append("API REST des commentaires accessible")
            
        except Exception as e:
            logger.warning(f"Erreur lors de la vérification des problèmes de sécurité: {e}")
        
        return issues
    
    def check_sensitive_files(self, url: str) -> List[str]:
        """Vérifier les fichiers sensibles"""
        found_files = []
        
        def check_file(file_path):
            file_url = urljoin(url, file_path)
            try:
                response = self.session.get(file_url, timeout=5)
                if response.status_code == 200:
                    # Vérifier que c'est bien un fichier sensible
                    if file_path.endswith('.php') and 'wordpress' in response.text.lower():
                        with self.lock:
                            found_files.append(file_path)
                    elif file_path.endswith(('.txt', '.html', '.log')) and len(response.text) > 0:
                        with self.lock:
                            found_files.append(file_path)
                    elif file_path == '.htaccess' and 'rewrite' in response.text.lower():
                        with self.lock:
                            found_files.append(file_path)
            except:
                pass
        
        # Utiliser des threads pour accélérer la vérification
        with concurrent.futures.ThreadPoolExecutor(max_workers=10) as executor:
            executor.map(check_file, self.sensitive_files)
        
        return found_files
    
    def enumerate_users(self, url: str) -> List[str]:
        """Énumérer les utilisateurs WordPress"""
        users = []
        
        try:
            # Méthode 1: API REST
            users_url = urljoin(url, 'wp-json/wp/v2/users')
            response = self.session.get(users_url)
            if response.status_code == 200:
                try:
                    users_data = response.json()
                    if isinstance(users_data, list):
                        for user in users_data:
                            username = user.get('slug') or user.get('name')
                            if username:
                                users.append(username)
                except:
                    pass
            
            # Méthode 2: Énumération par ID
            if not users:
                for user_id in range(1, 11):  # Vérifier les 10 premiers IDs
                    user_url = urljoin(url, f'wp-json/wp/v2/users/{user_id}')
                    response = self.session.get(user_url)
                    if response.status_code == 200:
                        try:
                            user_data = response.json()
                            username = user_data.get('slug') or user_data.get('name')
                            if username and username not in users:
                                users.append(username)
                        except:
                            pass
            
            # Méthode 3: Énumération par auteur
            if not users:
                for author_id in range(1, 6):  # Vérifier les 5 premiers auteurs
                    author_url = urljoin(url, f'?author={author_id}')
                    response = self.session.get(author_url)
                    if response.status_code == 200:
                        # Extraire le nom d'utilisateur de l'URL de redirection
                        if 'author/' in response.url:
                            username = response.url.split('author/')[1].split('/')[0]
                            if username and username not in users:
                                users.append(username)
            
        except Exception as e:
            logger.warning(f"Erreur lors de l'énumération des utilisateurs: {e}")
        
        return users
    
    def calculate_risk_score(self, vulnerabilities: List[Vulnerability], security_issues: List[str], sensitive_files: List[str]) -> float:
        """Calculer le score de risque"""
        score = 0.0
        
        # Points pour les vulnérabilités
        severity_scores = {
            'CRITICAL': 25.0,
            'HIGH': 15.0,
            'MEDIUM': 10.0,
            'LOW': 5.0
        }
        
        for vuln in vulnerabilities:
            score += severity_scores.get(vuln.severity, 5.0)
        
        # Points pour les problèmes de sécurité
        score += len(security_issues) * 5.0
        
        # Points pour les fichiers sensibles
        score += len(sensitive_files) * 3.0
        
        # Limiter à 100
        return min(score, 100.0)
    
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
    
    def save_scan_result(self, result: ScanResult):
        """Sauvegarder le résultat dans la base"""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        
        # Sauvegarder le résultat principal
        cursor.execute('''
            INSERT INTO scan_results 
            (target_url, wordpress_version, plugins_count, themes_count, vulnerabilities_count, 
             security_issues_count, risk_score, risk_level, scan_duration, timestamp)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        ''', (
            result.target_url,
            result.wordpress_version,
            len(result.plugins),
            len(result.themes),
            len(result.vulnerabilities),
            len(result.security_issues),
            result.risk_score,
            result.risk_level,
            result.scan_duration,
            result.timestamp.isoformat()
        ))
        
        scan_id = cursor.lastrowid
        
        # Sauvegarder les plugins
        for plugin in result.plugins:
            cursor.execute('''
                INSERT INTO detected_plugins 
                (scan_id, name, version, path, active, vulnerable, vulnerabilities)
                VALUES (?, ?, ?, ?, ?, ?, ?)
            ''', (
                scan_id,
                plugin.name,
                plugin.version,
                plugin.path,
                plugin.active,
                plugin.vulnerable,
                json.dumps(plugin.vulnerabilities)
            ))
        
        # Sauvegarder les thèmes
        for theme in result.themes:
            cursor.execute('''
                INSERT INTO detected_themes 
                (scan_id, name, version, path, active, vulnerable, vulnerabilities)
                VALUES (?, ?, ?, ?, ?, ?, ?)
            ''', (
                scan_id,
                theme.name,
                theme.version,
                theme.path,
                theme.active,
                theme.vulnerable,
                json.dumps(theme.vulnerabilities)
            ))
        
        conn.commit()
        conn.close()
    
    def get_scan_statistics(self) -> Dict[str, Any]:
        """Obtenir les statistiques des scans"""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        
        # Statistiques générales
        cursor.execute('SELECT COUNT(*) FROM scan_results')
        total_scans = cursor.fetchone()[0]
        
        cursor.execute('SELECT AVG(risk_score) FROM scan_results')
        avg_risk_score = cursor.fetchone()[0] or 0
        
        cursor.execute('SELECT AVG(vulnerabilities_count) FROM scan_results')
        avg_vulnerabilities = cursor.fetchone()[0] or 0
        
        # Statistiques par niveau de risque
        cursor.execute('''
            SELECT risk_level, COUNT(*) 
            FROM scan_results 
            GROUP BY risk_level
        ''')
        risk_levels = dict(cursor.fetchall())
        
        # Top des plugins vulnérables
        cursor.execute('''
            SELECT name, COUNT(*) as count
            FROM detected_plugins 
            WHERE vulnerable = 1
            GROUP BY name
            ORDER BY count DESC
            LIMIT 10
        ''')
        top_vulnerable_plugins = cursor.fetchall()
        
        # Top des vulnérabilités
        cursor.execute('''
            SELECT severity, COUNT(*) as count
            FROM vulnerabilities
            GROUP BY severity
            ORDER BY count DESC
        ''')
        vulnerabilities_by_severity = cursor.fetchall()
        
        conn.close()
        
        return {
            'total_scans': total_scans,
            'avg_risk_score': avg_risk_score,
            'avg_vulnerabilities': avg_vulnerabilities,
            'risk_levels': risk_levels,
            'top_vulnerable_plugins': top_vulnerable_plugins,
            'vulnerabilities_by_severity': vulnerabilities_by_severity
        }
    
    def generate_report(self, output_format: str = 'json') -> str:
        """Générer un rapport"""
        stats = self.get_scan_statistics()
        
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
            <title>Rapport de Scan WordPress</title>
            <style>
                body {{ font-family: Arial, sans-serif; margin: 20px; }}
                .header {{ background-color: #0073aa; color: white; padding: 20px; text-align: center; }}
                .stats {{ display: flex; justify-content: space-around; margin: 20px 0; }}
                .stat-box {{ background-color: #f0f0f0; padding: 20px; border-radius: 5px; text-align: center; }}
                .risk-critical {{ background-color: #dc3545; color: white; }}
                .risk-high {{ background-color: #fd7e14; color: white; }}
                .risk-medium {{ background-color: #ffc107; }}
                .risk-low {{ background-color: #28a745; color: white; }}
                .risk-safe {{ background-color: #6c757d; color: white; }}
                table {{ width: 100%; border-collapse: collapse; margin: 20px 0; }}
                th, td {{ border: 1px solid #ddd; padding: 8px; text-align: left; }}
                th {{ background-color: #f2f2f2; }}
            </style>
        </head>
        <body>
            <div class="header">
                <h1>🔍 Rapport de Scan WordPress</h1>
                <p>Généré le {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}</p>
            </div>
            
            <div class="stats">
                <div class="stat-box">
                    <h3>Total Scans</h3>
                    <h2>{stats['total_scans']}</h2>
                </div>
                <div class="stat-box">
                    <h3>Score Moyen</h3>
                    <h2>{stats['avg_risk_score']:.1f}</h2>
                </div>
                <div class="stat-box">
                    <h3>Vulnérabilités Moyennes</h3>
                    <h2>{stats['avg_vulnerabilities']:.1f}</h2>
                </div>
            </div>
            
            <h2>Répartition par Niveau de Risque</h2>
            <div class="stats">
        """
        
        for level, count in stats['risk_levels'].items():
            html += f'<div class="stat-box risk-{level.lower()}"><h3>{level}</h3><h2>{count}</h2></div>'
        
        html += """
            </div>
            
            <h2>Top des Plugins Vulnérables</h2>
            <table>
                <tr>
                    <th>Plugin</th>
                    <th>Nombre de Sites Affectés</th>
                </tr>
        """
        
        for plugin, count in stats['top_vulnerable_plugins']:
            html += f"<tr><td>{plugin}</td><td>{count}</td></tr>"
        
        html += """
            </table>
            
            <h2>Vulnérabilités par Sévérité</h2>
            <table>
                <tr>
                    <th>Sévérité</th>
                    <th>Nombre</th>
                </tr>
        """
        
        for severity, count in stats['vulnerabilities_by_severity']:
            html += f"<tr><td>{severity}</td><td>{count}</td></tr>"
        
        html += """
            </table>
        </body>
        </html>
        """
        
        return html

def print_scan_result(result: ScanResult, detailed: bool = False):
    """Afficher les résultats du scan"""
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
    print(f"{color}🔍 SCAN WORDPRESS{Style.RESET_ALL}")
    print(f"{color}{'='*80}{Style.RESET_ALL}")
    
    print(f"🎯 Site web: {result.target_url}")
    print(f"🔧 Version WordPress: {result.wordpress_version}")
    print(f"🎯 Score de risque: {color}{result.risk_score:.1f}/100{Style.RESET_ALL}")
    print(f"⚠️  Niveau: {color}{result.risk_level}{Style.RESET_ALL}")
    print(f"⏱️  Durée du scan: {result.scan_duration:.2f}s")
    print(f"📅 Scanné le: {result.timestamp.strftime('%Y-%m-%d %H:%M:%S')}")
    
    # Résumé
    print(f"\n{Fore.CYAN}📊 RÉSUMÉ{Style.RESET_ALL}")
    print(f"  Plugins détectés: {len(result.plugins)}")
    print(f"  Thèmes détectés: {len(result.themes)}")
    print(f"  Vulnérabilités: {len(result.vulnerabilities)}")
    print(f"  Problèmes de sécurité: {len(result.security_issues)}")
    print(f"  Fichiers sensibles: {len(result.sensitive_files)}")
    print(f"  Utilisateurs énumérés: {len(result.users_enumerated)}")
    
    if detailed:
        # Plugins détaillés
        if result.plugins:
            print(f"\n{Fore.CYAN}🔌 PLUGINS DÉTECTÉS{Style.RESET_ALL}")
            plugin_table = []
            for plugin in result.plugins:
                status = "✅ Actif" if plugin.active else "⚪ Inactif"
                vuln_status = "🔴 Vulnérable" if plugin.vulnerable else "✅ Sûr"
                plugin_table.append([
                    plugin.name,
                    plugin.version,
                    status,
                    vuln_status
                ])
            
            print(tabulate(plugin_table, headers=['Plugin', 'Version', 'Statut', 'Sécurité'], tablefmt='grid'))
        
        # Thèmes détaillés
        if result.themes:
            print(f"\n{Fore.CYAN}🎨 THÈMES DÉTECTÉS{Style.RESET_ALL}")
            theme_table = []
            for theme in result.themes:
                status = "✅ Actif" if theme.active else "⚪ Inactif"
                vuln_status = "🔴 Vulnérable" if theme.vulnerable else "✅ Sûr"
                theme_table.append([
                    theme.name,
                    theme.version,
                    status,
                    vuln_status
                ])
            
            print(tabulate(theme_table, headers=['Thème', 'Version', 'Statut', 'Sécurité'], tablefmt='grid'))
        
        # Vulnérabilités
        if result.vulnerabilities:
            print(f"\n{Fore.RED}🚨 VULNÉRABILITÉS DÉTECTÉES{Style.RESET_ALL}")
            vuln_table = []
            for vuln in result.vulnerabilities:
                vuln_table.append([
                    vuln.cve_id,
                    vuln.plugin_name,
                    vuln.severity,
                    vuln.title[:50] + "..." if len(vuln.title) > 50 else vuln.title
                ])
            
            print(tabulate(vuln_table, headers=['CVE ID', 'Plugin/Thème', 'Sévérité', 'Titre'], tablefmt='grid'))
        
        # Problèmes de sécurité
        if result.security_issues:
            print(f"\n{Fore.YELLOW}⚠️  PROBLÈMES DE SÉCURITÉ{Style.RESET_ALL}")
            for i, issue in enumerate(result.security_issues, 1):
                print(f"  {i}. {issue}")
        
        # Fichiers sensibles
        if result.sensitive_files:
            print(f"\n{Fore.YELLOW}📁 FICHIERS SENSIBLES ACCESSIBLES{Style.RESET_ALL}")
            for i, file_path in enumerate(result.sensitive_files, 1):
                print(f"  {i}. {file_path}")
        
        # Utilisateurs énumérés
        if result.users_enumerated:
            print(f"\n{Fore.YELLOW}👥 UTILISATEURS ÉNUMÉRÉS{Style.RESET_ALL}")
            for i, username in enumerate(result.users_enumerated, 1):
                print(f"  {i}. {username}")

def main():
    """Fonction principale"""
    parser = argparse.ArgumentParser(description='🔍 Scanner de Vulnérabilités WordPress')
    parser.add_argument('--url', '-u', help='URL du site WordPress à scanner')
    parser.add_argument('--detailed', '-d', action='store_true', help='Affichage détaillé')
    parser.add_argument('--output', '-o', help='Fichier de sortie pour le rapport')
    parser.add_argument('--format', choices=['json', 'html'], default='json', help='Format du rapport')
    parser.add_argument('--stats', '-s', action='store_true', help='Afficher les statistiques')
    parser.add_argument('--db', default='wp_vulnerabilities.db', help='Chemin de la base de données')
    parser.add_argument('--web', action='store_true', help='Lancer l\'interface web')
    
    args = parser.parse_args()
    
    # Initialiser le scanner
    scanner = WordPressScanner(args.db)
    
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
                <title>Scanner WordPress</title>
                <style>
                    body { font-family: Arial, sans-serif; margin: 20px; }
                    .container { max-width: 1000px; margin: 0 auto; }
                    input[type="url"] { width: 60%; padding: 10px; margin: 10px; }
                    button { padding: 10px 20px; margin: 10px; }
                    .result { margin: 20px 0; padding: 20px; border: 1px solid #ddd; }
                    .safe { background-color: #d4edda; }
                    .low { background-color: #fff3cd; }
                    .medium { background-color: #ffeaa7; }
                    .high { background-color: #f8d7da; }
                    .critical { background-color: #f5c6cb; }
                    .progress { display: none; }
                    .stats { display: flex; gap: 20px; margin: 20px 0; }
                    .stat-box { background: #f8f9fa; padding: 15px; border-radius: 5px; text-align: center; }
                </style>
            </head>
            <body>
                <div class="container">
                    <h1>🔍 Scanner de Vulnérabilités WordPress</h1>
                    <form id="scanForm">
                        <input type="url" id="url" placeholder="https://example.com" required>
                        <button type="submit">Scanner</button>
                    </form>
                    <div id="progress" class="progress">
                        <p>Scan en cours... Cela peut prendre plusieurs minutes.</p>
                    </div>
                    <div id="result"></div>
                </div>
                
                <script>
                document.getElementById('scanForm').onsubmit = function(e) {
                    e.preventDefault();
                    const url = document.getElementById('url').value;
                    
                    document.getElementById('progress').style.display = 'block';
                    document.getElementById('result').innerHTML = '';
                    
                    fetch('/scan', {
                        method: 'POST',
                        headers: {'Content-Type': 'application/json'},
                        body: JSON.stringify({url: url})
                    })
                    .then(response => response.json())
                    .then(data => {
                        document.getElementById('progress').style.display = 'none';
                        
                        if (data.error) {
                            document.getElementById('result').innerHTML = `<div class="result"><h3>Erreur</h3><p>${data.error}</p></div>`;
                            return;
                        }
                        
                        const resultDiv = document.getElementById('result');
                        resultDiv.innerHTML = `
                            <div class="result ${data.risk_level.toLowerCase()}">
                                <h3>Résultat pour: ${data.target_url}</h3>
                                <div class="stats">
                                    <div class="stat-box">
                                        <h4>Score de Risque</h4>
                                        <h2>${data.risk_score}/100</h2>
                                    </div>
                                    <div class="stat-box">
                                        <h4>Niveau</h4>
                                        <h2>${data.risk_level}</h2>
                                    </div>
                                    <div class="stat-box">
                                        <h4>WordPress</h4>
                                        <h2>${data.wordpress_version}</h2>
                                    </div>
                                    <div class="stat-box">
                                        <h4>Plugins</h4>
                                        <h2>${data.plugins_count}</h2>
                                    </div>
                                </div>
                                <div class="stats">
                                    <div class="stat-box">
                                        <h4>Vulnérabilités</h4>
                                        <h2>${data.vulnerabilities_count}</h2>
                                    </div>
                                    <div class="stat-box">
                                        <h4>Problèmes Sécurité</h4>
                                        <h2>${data.security_issues_count}</h2>
                                    </div>
                                    <div class="stat-box">
                                        <h4>Fichiers Sensibles</h4>
                                        <h2>${data.sensitive_files_count}</h2>
                                    </div>
                                    <div class="stat-box">
                                        <h4>Durée</h4>
                                        <h2>${data.scan_duration.toFixed(1)}s</h2>
                                    </div>
                                </div>
                            </div>
                        `;
                    })
                    .catch(error => {
                        document.getElementById('progress').style.display = 'none';
                        document.getElementById('result').innerHTML = `<div class="result"><h3>Erreur</h3><p>${error}</p></div>`;
                    });
                };
                </script>
            </body>
            </html>
            ''')
        
        @app.route('/scan', methods=['POST'])
        def scan():
            try:
                url = request.json['url']
                result = scanner.scan_wordpress_site(url)
                return jsonify({
                    'target_url': result.target_url,
                    'wordpress_version': result.wordpress_version,
                    'risk_score': result.risk_score,
                    'risk_level': result.risk_level,
                    'plugins_count': len(result.plugins),
                    'themes_count': len(result.themes),
                    'vulnerabilities_count': len(result.vulnerabilities),
                    'security_issues_count': len(result.security_issues),
                    'sensitive_files_count': len(result.sensitive_files),
                    'scan_duration': result.scan_duration
                })
            except Exception as e:
                return jsonify({'error': str(e)})
        
        print("🌐 Interface web lancée sur http://localhost:5000")
        app.run(debug=True)
        return
    
    # Afficher les statistiques
    if args.stats:
        stats = scanner.get_scan_statistics()
        print(f"\n{Fore.CYAN}📊 STATISTIQUES{Style.RESET_ALL}")
        print(f"Total des scans: {stats['total_scans']}")
        print(f"Score moyen: {stats['avg_risk_score']:.1f}")
        print(f"Vulnérabilités moyennes: {stats['avg_vulnerabilities']:.1f}")
        
        if stats['risk_levels']:
            print(f"\n{Fore.CYAN}📈 RÉPARTITION PAR NIVEAU:{Style.RESET_ALL}")
            for level, count in stats['risk_levels'].items():
                print(f"  {level}: {count}")
        
        if stats['top_vulnerable_plugins']:
            print(f"\n{Fore.CYAN}🔌 TOP PLUGINS VULNÉRABLES:{Style.RESET_ALL}")
            for plugin, count in stats['top_vulnerable_plugins']:
                print(f"  {plugin}: {count} sites")
        
        if args.output:
            report = scanner.generate_report(args.format)
            with open(args.output, 'w') as f:
                f.write(report)
            print(f"✅ Rapport sauvegardé: {args.output}")
        
        return
    
    # Scanner une URL
    if args.url:
        try:
            result = scanner.scan_wordpress_site(args.url)
            print_scan_result(result, args.detailed)
            
            if args.output:
                if args.format == 'json':
                    report_data = {
                        'target_url': result.target_url,
                        'wordpress_version': result.wordpress_version,
                        'risk_score': result.risk_score,
                        'risk_level': result.risk_level,
                        'plugins': [{'name': p.name, 'version': p.version, 'vulnerable': p.vulnerable} for p in result.plugins],
                        'themes': [{'name': t.name, 'version': t.version, 'vulnerable': t.vulnerable} for t in result.themes],
                        'vulnerabilities': [{'cve_id': v.cve_id, 'severity': v.severity, 'title': v.title} for v in result.vulnerabilities],
                        'security_issues': result.security_issues,
                        'sensitive_files': result.sensitive_files,
                        'users_enumerated': result.users_enumerated,
                        'scan_duration': result.scan_duration,
                        'timestamp': result.timestamp.isoformat()
                    }
                    with open(args.output, 'w') as f:
                        json.dump(report_data, f, indent=2)
                else:
                    report = scanner.generate_report(args.format)
                    with open(args.output, 'w') as f:
                        f.write(report)
                
                print(f"✅ Rapport sauvegardé: {args.output}")
        
        except Exception as e:
            print(f"❌ Erreur lors du scan: {str(e)}")
            sys.exit(1)
        
        return
    
    # Afficher l'aide si aucune option
    parser.print_help()

if __name__ == '__main__':
    main()