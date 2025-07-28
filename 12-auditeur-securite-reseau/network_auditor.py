#!/usr/bin/env python3
"""
🌐 Auditeur de Sécurité Réseau - Projet 12
Scan des équipements réseau, tests de mots de passe par défaut et audit de sécurité
"""

import re
import json
import sqlite3
import socket
import time
import nmap
import logging
import argparse
import sys
import os
import threading
from datetime import datetime, timedelta
from typing import Dict, List, Tuple, Optional, Any
from dataclasses import dataclass, asdict
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor, as_completed
import ipaddress
import subprocess

import requests
import paramiko
from netaddr import IPNetwork, IPAddress
from colorama import init, Fore, Style
from tabulate import tabulate
from tqdm import tqdm

# Initialisation colorama
init(autoreset=True)

# Configuration du logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s',
    handlers=[
        logging.FileHandler('network_auditor.log'),
        logging.StreamHandler()
    ]
)
logger = logging.getLogger(__name__)

@dataclass
class NetworkDevice:
    """Représente un équipement réseau"""
    ip_address: str
    hostname: str = "Unknown"
    mac_address: str = "Unknown"
    vendor: str = "Unknown"
    device_type: str = "Unknown"
    os_detection: str = "Unknown"
    open_ports: List[int] = None
    services: Dict[int, str] = None
    vulnerabilities: List[Dict] = None
    risk_score: float = 0.0
    risk_level: str = "UNKNOWN"
    last_seen: datetime = None
    
    def __post_init__(self):
        if self.open_ports is None:
            self.open_ports = []
        if self.services is None:
            self.services = {}
        if self.vulnerabilities is None:
            self.vulnerabilities = []
        if self.last_seen is None:
            self.last_seen = datetime.now()

@dataclass
class ServiceVulnerability:
    """Représente une vulnérabilité de service"""
    service_name: str
    port: int
    vulnerability_type: str
    severity: str
    description: str
    default_credentials: List[Tuple[str, str]] = None
    exploit_available: bool = False
    remediation: str = ""
    cve_ids: List[str] = None
    
    def __post_init__(self):
        if self.default_credentials is None:
            self.default_credentials = []
        if self.cve_ids is None:
            self.cve_ids = []

@dataclass
class AuditResult:
    """Résultat complet d'un audit réseau"""
    network_range: str
    devices_found: List[NetworkDevice]
    total_devices: int
    vulnerable_devices: int
    high_risk_devices: int
    services_summary: Dict[str, int]
    vulnerabilities_summary: Dict[str, int]
    scan_duration: float
    timestamp: datetime
    recommendations: List[str]

class NetworkAuditor:
    """Auditeur principal pour la sécurité réseau"""
    
    def __init__(self, db_path: str = "network_audit.db"):
        self.db_path = db_path
        self.nm = nmap.PortScanner()
        
        # Initialiser la base de données
        self.init_database()
        
        # Charger les vulnérabilités de services
        self.load_service_vulnerabilities()
        
        # Mots de passe par défaut communs
        self.default_credentials = {
            'ssh': [
                ('admin', 'admin'), ('root', 'root'), ('admin', 'password'),
                ('root', 'password'), ('admin', ''), ('root', ''),
                ('admin', '123456'), ('root', '123456'), ('user', 'user'),
                ('admin', 'admin123'), ('root', 'toor'), ('admin', 'pass')
            ],
            'ftp': [
                ('admin', 'admin'), ('ftp', 'ftp'), ('anonymous', ''),
                ('admin', 'password'), ('user', 'user'), ('ftp', 'password'),
                ('admin', ''), ('root', 'root'), ('guest', 'guest')
            ],
            'telnet': [
                ('admin', 'admin'), ('root', 'root'), ('admin', 'password'),
                ('admin', ''), ('user', 'user'), ('guest', 'guest'),
                ('admin', '123456'), ('root', 'password')
            ],
            'http': [
                ('admin', 'admin'), ('admin', 'password'), ('admin', ''),
                ('root', 'root'), ('admin', '123456'), ('user', 'user'),
                ('admin', 'pass'), ('administrator', 'admin')
            ],
            'snmp': [
                ('public',), ('private',), ('community',), ('manager',)
            ]
        }
        
        # Ports communs à scanner
        self.common_ports = [
            21, 22, 23, 25, 53, 80, 110, 135, 139, 143, 443, 993, 995,
            1433, 3306, 3389, 5432, 5900, 8080, 8443, 161, 162, 389, 636,
            1521, 1723, 2049, 111, 445, 993, 995, 587, 465, 143, 993
        ]
        
        # Services critiques à auditer
        self.critical_services = {
            21: 'FTP',
            22: 'SSH',
            23: 'Telnet',
            25: 'SMTP',
            53: 'DNS',
            80: 'HTTP',
            135: 'RPC',
            139: 'NetBIOS',
            143: 'IMAP',
            389: 'LDAP',
            443: 'HTTPS',
            445: 'SMB',
            993: 'IMAPS',
            995: 'POP3S',
            1433: 'SQL Server',
            1521: 'Oracle',
            3306: 'MySQL',
            3389: 'RDP',
            5432: 'PostgreSQL',
            5900: 'VNC',
            8080: 'HTTP Alt',
            8443: 'HTTPS Alt',
            161: 'SNMP'
        }
        
        # Thread lock pour thread safety
        self.lock = threading.Lock()
    
    def init_database(self):
        """Initialiser la base de données SQLite"""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        
        # Table des équipements réseau
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS network_devices (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ip_address TEXT UNIQUE NOT NULL,
                hostname TEXT,
                mac_address TEXT,
                vendor TEXT,
                device_type TEXT,
                os_detection TEXT,
                open_ports TEXT,
                services TEXT,
                vulnerabilities TEXT,
                risk_score REAL,
                risk_level TEXT,
                last_seen TEXT,
                created_at TEXT DEFAULT CURRENT_TIMESTAMP
            )
        ''')
        
        # Table des vulnérabilités de services
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS service_vulnerabilities (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                service_name TEXT NOT NULL,
                port INTEGER,
                vulnerability_type TEXT,
                severity TEXT,
                description TEXT,
                default_credentials TEXT,
                exploit_available BOOLEAN,
                remediation TEXT,
                cve_ids TEXT,
                created_at TEXT DEFAULT CURRENT_TIMESTAMP
            )
        ''')
        
        # Table des résultats d'audit
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS audit_results (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                network_range TEXT NOT NULL,
                devices_found INTEGER,
                vulnerable_devices INTEGER,
                high_risk_devices INTEGER,
                services_summary TEXT,
                vulnerabilities_summary TEXT,
                scan_duration REAL,
                timestamp TEXT NOT NULL,
                recommendations TEXT
            )
        ''')
        
        # Table des scans de ports
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS port_scans (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                device_ip TEXT NOT NULL,
                port INTEGER,
                service TEXT,
                version TEXT,
                state TEXT,
                timestamp TEXT NOT NULL,
                FOREIGN KEY (device_ip) REFERENCES network_devices (ip_address)
            )
        ''')
        
        conn.commit()
        conn.close()
    
    def load_service_vulnerabilities(self):
        """Charger les vulnérabilités de services"""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        
        cursor.execute('SELECT COUNT(*) FROM service_vulnerabilities')
        count = cursor.fetchone()[0]
        
        if count == 0:
            # Charger des vulnérabilités d'exemple
            sample_vulnerabilities = [
                {
                    'service_name': 'SSH',
                    'port': 22,
                    'vulnerability_type': 'Default Credentials',
                    'severity': 'HIGH',
                    'description': 'Service SSH avec mots de passe par défaut',
                    'default_credentials': json.dumps([['admin', 'admin'], ['root', 'root']]),
                    'exploit_available': True,
                    'remediation': 'Changer les mots de passe par défaut et désactiver l\'authentification par mot de passe',
                    'cve_ids': json.dumps(['CVE-2023-EXAMPLE-SSH'])
                },
                {
                    'service_name': 'FTP',
                    'port': 21,
                    'vulnerability_type': 'Anonymous Access',
                    'severity': 'MEDIUM',
                    'description': 'Serveur FTP permettant l\'accès anonyme',
                    'default_credentials': json.dumps([['anonymous', '']]),
                    'exploit_available': True,
                    'remediation': 'Désactiver l\'accès anonyme et utiliser des comptes authentifiés',
                    'cve_ids': json.dumps(['CVE-2023-EXAMPLE-FTP'])
                },
                {
                    'service_name': 'Telnet',
                    'port': 23,
                    'vulnerability_type': 'Unencrypted Protocol',
                    'severity': 'CRITICAL',
                    'description': 'Protocole Telnet non chiffré exposé',
                    'default_credentials': json.dumps([['admin', 'admin'], ['root', 'root']]),
                    'exploit_available': True,
                    'remediation': 'Remplacer Telnet par SSH et désactiver le service',
                    'cve_ids': json.dumps(['CVE-2023-EXAMPLE-TELNET'])
                },
                {
                    'service_name': 'HTTP',
                    'port': 80,
                    'vulnerability_type': 'Default Web Interface',
                    'severity': 'MEDIUM',
                    'description': 'Interface web avec authentification par défaut',
                    'default_credentials': json.dumps([['admin', 'admin'], ['admin', 'password']]),
                    'exploit_available': False,
                    'remediation': 'Changer les identifiants par défaut et utiliser HTTPS',
                    'cve_ids': json.dumps([])
                },
                {
                    'service_name': 'SNMP',
                    'port': 161,
                    'vulnerability_type': 'Default Community String',
                    'severity': 'HIGH',
                    'description': 'Service SNMP avec community string par défaut',
                    'default_credentials': json.dumps([['public'], ['private']]),
                    'exploit_available': True,
                    'remediation': 'Changer les community strings et utiliser SNMPv3',
                    'cve_ids': json.dumps(['CVE-2023-EXAMPLE-SNMP'])
                },
                {
                    'service_name': 'SMB',
                    'port': 445,
                    'vulnerability_type': 'Anonymous Access',
                    'severity': 'HIGH',
                    'description': 'Partage SMB accessible anonymement',
                    'default_credentials': json.dumps([['guest', ''], ['anonymous', '']]),
                    'exploit_available': True,
                    'remediation': 'Désactiver l\'accès anonyme et configurer l\'authentification',
                    'cve_ids': json.dumps(['CVE-2023-EXAMPLE-SMB'])
                }
            ]
            
            for vuln in sample_vulnerabilities:
                cursor.execute('''
                    INSERT OR IGNORE INTO service_vulnerabilities 
                    (service_name, port, vulnerability_type, severity, description, 
                     default_credentials, exploit_available, remediation, cve_ids)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                ''', (
                    vuln['service_name'], vuln['port'], vuln['vulnerability_type'],
                    vuln['severity'], vuln['description'], vuln['default_credentials'],
                    vuln['exploit_available'], vuln['remediation'], vuln['cve_ids']
                ))
            
            conn.commit()
        
        conn.close()
        logger.info(f"Vulnérabilités de services chargées: {count} enregistrements")
    
    def discover_network_devices(self, network_range: str) -> List[NetworkDevice]:
        """Découvrir les équipements sur le réseau"""
        logger.info(f"Découverte des équipements sur {network_range}")
        devices = []
        
        try:
            # Scan de découverte rapide
            self.nm.scan(hosts=network_range, arguments='-sn')
            
            for host in self.nm.all_hosts():
                if self.nm[host]['status']['state'] == 'up':
                    device = NetworkDevice(ip_address=host)
                    
                    # Obtenir le hostname si disponible
                    if 'hostnames' in self.nm[host] and self.nm[host]['hostnames']:
                        device.hostname = self.nm[host]['hostnames'][0]['name']
                    
                    # Obtenir l'adresse MAC si disponible
                    if 'addresses' in self.nm[host] and 'mac' in self.nm[host]['addresses']:
                        device.mac_address = self.nm[host]['addresses']['mac']
                        # Tenter de déterminer le vendor depuis la MAC
                        device.vendor = self.get_vendor_from_mac(device.mac_address)
                    
                    devices.append(device)
            
            logger.info(f"Équipements découverts: {len(devices)}")
            return devices
            
        except Exception as e:
            logger.error(f"Erreur lors de la découverte réseau: {e}")
            return devices
    
    def get_vendor_from_mac(self, mac_address: str) -> str:
        """Obtenir le vendor depuis l'adresse MAC"""
        # Base de données simplifiée des vendors MAC
        mac_vendors = {
            '00:50:56': 'VMware',
            '08:00:27': 'VirtualBox',
            '52:54:00': 'QEMU',
            '00:0C:29': 'VMware',
            '00:1B:21': 'Intel',
            '00:25:90': 'Samsung',
            '28:CF:E9': 'Apple',
            '3C:97:0E': 'Wistron',
            '00:E0:4C': 'Realtek'
        }
        
        if mac_address and len(mac_address) >= 8:
            oui = mac_address[:8].upper()
            return mac_vendors.get(oui, "Unknown")
        
        return "Unknown"
    
    def scan_device_ports(self, device: NetworkDevice, port_range: str = None) -> NetworkDevice:
        """Scanner les ports d'un équipement"""
        try:
            ports_to_scan = port_range if port_range else ','.join(map(str, self.common_ports))
            
            logger.debug(f"Scan des ports pour {device.ip_address}")
            self.nm.scan(device.ip_address, ports_to_scan, arguments='-sV -O --script=default')
            
            if device.ip_address in self.nm.all_hosts():
                host_info = self.nm[device.ip_address]
                
                # Détection OS
                if 'osmatch' in host_info and host_info['osmatch']:
                    device.os_detection = host_info['osmatch'][0]['name']
                
                # Scanner les ports
                if 'tcp' in host_info:
                    for port, port_info in host_info['tcp'].items():
                        if port_info['state'] == 'open':
                            device.open_ports.append(port)
                            service_name = port_info.get('name', 'unknown')
                            service_version = port_info.get('version', '')
                            device.services[port] = f"{service_name} {service_version}".strip()
            
            logger.debug(f"Ports ouverts pour {device.ip_address}: {device.open_ports}")
            return device
            
        except Exception as e:
            logger.warning(f"Erreur lors du scan des ports pour {device.ip_address}: {e}")
            return device
    
    def test_default_credentials(self, device: NetworkDevice) -> List[Dict]:
        """Tester les mots de passe par défaut"""
        vulnerabilities = []
        
        for port in device.open_ports:
            service_name = self.critical_services.get(port, '').lower()
            
            if service_name in ['ssh', 'ftp', 'telnet']:
                vulns = self.test_service_credentials(device.ip_address, port, service_name)
                vulnerabilities.extend(vulns)
            elif service_name == 'http' or port in [80, 8080]:
                vulns = self.test_web_interface(device.ip_address, port)
                vulnerabilities.extend(vulns)
            elif service_name == 'snmp' or port == 161:
                vulns = self.test_snmp_community(device.ip_address, port)
                vulnerabilities.extend(vulns)
        
        return vulnerabilities
    
    def test_service_credentials(self, ip: str, port: int, service: str) -> List[Dict]:
        """Tester les identifiants par défaut pour un service"""
        vulnerabilities = []
        
        if service not in self.default_credentials:
            return vulnerabilities
        
        for username, password in self.default_credentials[service]:
            try:
                if service == 'ssh':
                    if self.test_ssh_login(ip, port, username, password):
                        vuln = {
                            'type': 'Default SSH Credentials',
                            'severity': 'CRITICAL',
                            'description': f"SSH accessible avec {username}:{password}",
                            'port': port,
                            'credentials': f"{username}:{password}"
                        }
                        vulnerabilities.append(vuln)
                        logger.warning(f"Identifiants SSH par défaut trouvés sur {ip}:{port}")
                        break  # Ne tester qu'un seul compte qui fonctionne
                
                elif service == 'ftp':
                    if self.test_ftp_login(ip, port, username, password):
                        vuln = {
                            'type': 'Default FTP Credentials',
                            'severity': 'HIGH',
                            'description': f"FTP accessible avec {username}:{password}",
                            'port': port,
                            'credentials': f"{username}:{password}"
                        }
                        vulnerabilities.append(vuln)
                        logger.warning(f"Identifiants FTP par défaut trouvés sur {ip}:{port}")
                        break
                        
                elif service == 'telnet':
                    if self.test_telnet_login(ip, port, username, password):
                        vuln = {
                            'type': 'Default Telnet Credentials',
                            'severity': 'CRITICAL',
                            'description': f"Telnet accessible avec {username}:{password}",
                            'port': port,
                            'credentials': f"{username}:{password}"
                        }
                        vulnerabilities.append(vuln)
                        logger.warning(f"Identifiants Telnet par défaut trouvés sur {ip}:{port}")
                        break
                
            except Exception as e:
                logger.debug(f"Erreur lors du test {service} sur {ip}:{port}: {e}")
                continue
        
        return vulnerabilities
    
    def test_ssh_login(self, ip: str, port: int, username: str, password: str) -> bool:
        """Tester une connexion SSH"""
        try:
            ssh = paramiko.SSHClient()
            ssh.set_missing_host_key_policy(paramiko.AutoAddPolicy())
            ssh.connect(
                hostname=ip,
                port=port,
                username=username,
                password=password,
                timeout=5,
                allow_agent=False,
                look_for_keys=False
            )
            ssh.close()
            return True
        except:
            return False
    
    def test_ftp_login(self, ip: str, port: int, username: str, password: str) -> bool:
        """Tester une connexion FTP"""
        try:
            import ftplib
            ftp = ftplib.FTP()
            ftp.connect(ip, port, timeout=5)
            ftp.login(username, password)
            ftp.quit()
            return True
        except:
            return False
    
    def test_telnet_login(self, ip: str, port: int, username: str, password: str) -> bool:
        """Tester une connexion Telnet"""
        try:
            import telnetlib
            tn = telnetlib.Telnet(ip, port, timeout=5)
            tn.read_until(b"login: ", timeout=5)
            tn.write(username.encode('ascii') + b"\n")
            tn.read_until(b"Password: ", timeout=5)
            tn.write(password.encode('ascii') + b"\n")
            response = tn.read_some()
            tn.close()
            # Vérifier si la connexion a réussi (pas de "Login incorrect")
            return b"incorrect" not in response.lower()
        except:
            return False
    
    def test_web_interface(self, ip: str, port: int) -> List[Dict]:
        """Tester l'interface web pour des vulnérabilités"""
        vulnerabilities = []
        
        try:
            protocol = 'https' if port == 443 or port == 8443 else 'http'
            base_url = f"{protocol}://{ip}:{port}"
            
            # Tester l'accès à l'interface d'administration
            admin_paths = [
                '/admin', '/administrator', '/login', '/wp-admin',
                '/management', '/config', '/setup', '/control'
            ]
            
            for path in admin_paths:
                try:
                    url = base_url + path
                    response = requests.get(url, timeout=5, verify=False)
                    
                    if response.status_code == 200:
                        # Vérifier si c'est une page de connexion
                        if any(keyword in response.text.lower() for keyword in ['login', 'password', 'username', 'sign in']):
                            # Tester les identifiants par défaut
                            for username, password in self.default_credentials['http']:
                                if self.test_web_login(url, username, password):
                                    vuln = {
                                        'type': 'Default Web Credentials',
                                        'severity': 'HIGH',
                                        'description': f"Interface web accessible avec {username}:{password}",
                                        'port': port,
                                        'url': url,
                                        'credentials': f"{username}:{password}"
                                    }
                                    vulnerabilities.append(vuln)
                                    break
                        
                        # Vérifier les en-têtes de sécurité
                        security_headers = [
                            'X-Frame-Options',
                            'X-Content-Type-Options',
                            'X-XSS-Protection',
                            'Strict-Transport-Security'
                        ]
                        
                        missing_headers = [h for h in security_headers if h not in response.headers]
                        if missing_headers:
                            vuln = {
                                'type': 'Missing Security Headers',
                                'severity': 'MEDIUM',
                                'description': f"En-têtes de sécurité manquants: {', '.join(missing_headers)}",
                                'port': port,
                                'url': url
                            }
                            vulnerabilities.append(vuln)
                        
                        break  # Interface trouvée, ne pas tester les autres chemins
                
                except:
                    continue
        
        except Exception as e:
            logger.debug(f"Erreur lors du test web sur {ip}:{port}: {e}")
        
        return vulnerabilities
    
    def test_web_login(self, url: str, username: str, password: str) -> bool:
        """Tester une connexion sur interface web"""
        try:
            # Tenter une authentification HTTP Basic
            response = requests.get(url, auth=(username, password), timeout=5, verify=False)
            return response.status_code != 401
        except:
            return False
    
    def test_snmp_community(self, ip: str, port: int) -> List[Dict]:
        """Tester les community strings SNMP"""
        vulnerabilities = []
        
        for community in ['public', 'private', 'community']:
            try:
                # Tester avec snmpget (si disponible)
                cmd = f"snmpget -v2c -c {community} {ip} 1.3.6.1.2.1.1.1.0"
                result = subprocess.run(
                    cmd.split(),
                    capture_output=True,
                    text=True,
                    timeout=5
                )
                
                if result.returncode == 0 and 'No Such Object' not in result.stdout:
                    vuln = {
                        'type': 'Default SNMP Community',
                        'severity': 'HIGH',
                        'description': f"SNMP accessible avec community string '{community}'",
                        'port': port,
                        'community': community
                    }
                    vulnerabilities.append(vuln)
                    logger.warning(f"Community SNMP par défaut trouvée sur {ip}:{port}")
                    break
            
            except:
                continue
        
        return vulnerabilities
    
    def analyze_device_security(self, device: NetworkDevice) -> NetworkDevice:
        """Analyser la sécurité d'un équipement"""
        
        # Tester les mots de passe par défaut
        device.vulnerabilities = self.test_default_credentials(device)
        
        # Ajouter les vulnérabilités de services connus
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        
        for port in device.open_ports:
            cursor.execute('''
                SELECT * FROM service_vulnerabilities 
                WHERE port = ? OR service_name = ?
            ''', (port, self.critical_services.get(port, '')))
            
            service_vulns = cursor.fetchall()
            for vuln_data in service_vulns:
                # Vérifier si cette vulnérabilité s'applique
                service_vuln = {
                    'type': vuln_data[3],  # vulnerability_type
                    'severity': vuln_data[4],  # severity
                    'description': vuln_data[5],  # description
                    'port': port,
                    'service': vuln_data[1],  # service_name
                    'remediation': vuln_data[8]  # remediation
                }
                
                # Éviter les doublons
                if not any(v.get('type') == service_vuln['type'] and v.get('port') == port 
                          for v in device.vulnerabilities):
                    device.vulnerabilities.append(service_vuln)
        
        conn.close()
        
        # Calculer le score de risque
        device.risk_score = self.calculate_risk_score(device)
        device.risk_level = self.calculate_risk_level(device.risk_score)
        
        return device
    
    def calculate_risk_score(self, device: NetworkDevice) -> float:
        """Calculer le score de risque d'un équipement"""
        score = 0.0
        
        # Points pour les ports ouverts
        score += len(device.open_ports) * 2.0
        
        # Points pour les services critiques
        critical_ports = [21, 22, 23, 135, 139, 445, 3389, 161]
        for port in device.open_ports:
            if port in critical_ports:
                score += 10.0
        
        # Points pour les vulnérabilités
        severity_scores = {
            'CRITICAL': 25.0,
            'HIGH': 15.0,
            'MEDIUM': 10.0,
            'LOW': 5.0
        }
        
        for vuln in device.vulnerabilities:
            score += severity_scores.get(vuln.get('severity', 'LOW'), 5.0)
        
        # Bonus pour les services non chiffrés
        insecure_ports = [21, 23, 80, 139, 445]
        for port in device.open_ports:
            if port in insecure_ports:
                score += 5.0
        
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
    
    def audit_network(self, network_range: str, port_range: str = None) -> AuditResult:
        """Auditer un réseau complet"""
        start_time = time.time()
        logger.info(f"Démarrage de l'audit réseau pour {network_range}")
        
        # Découverte des équipements
        devices = self.discover_network_devices(network_range)
        total_devices = len(devices)
        
        if total_devices == 0:
            logger.warning("Aucun équipement découvert")
            return AuditResult(
                network_range=network_range,
                devices_found=[],
                total_devices=0,
                vulnerable_devices=0,
                high_risk_devices=0,
                services_summary={},
                vulnerabilities_summary={},
                scan_duration=time.time() - start_time,
                timestamp=datetime.now(),
                recommendations=[]
            )
        
        logger.info(f"Analyse de sécurité de {total_devices} équipements...")
        
        # Scan détaillé des équipements avec threading
        with ThreadPoolExecutor(max_workers=10) as executor:
            # Scan des ports
            port_futures = {
                executor.submit(self.scan_device_ports, device, port_range): device 
                for device in devices
            }
            
            for future in as_completed(port_futures):
                device = port_futures[future]
                try:
                    updated_device = future.result()
                    # Remplacer l'équipement dans la liste
                    idx = devices.index(device)
                    devices[idx] = updated_device
                except Exception as e:
                    logger.error(f"Erreur lors du scan de {device.ip_address}: {e}")
            
            # Analyse de sécurité
            security_futures = {
                executor.submit(self.analyze_device_security, device): device 
                for device in devices
            }
            
            for future in as_completed(security_futures):
                device = security_futures[future]
                try:
                    updated_device = future.result()
                    # Remplacer l'équipement dans la liste
                    idx = devices.index(device)
                    devices[idx] = updated_device
                except Exception as e:
                    logger.error(f"Erreur lors de l'analyse de {device.ip_address}: {e}")
        
        # Sauvegarder les résultats
        for device in devices:
            self.save_device(device)
        
        # Calculer les statistiques
        vulnerable_devices = len([d for d in devices if d.vulnerabilities])
        high_risk_devices = len([d for d in devices if d.risk_level in ['HIGH', 'CRITICAL']])
        
        # Résumé des services
        services_summary = {}
        for device in devices:
            for port, service in device.services.items():
                service_name = service.split()[0]
                services_summary[service_name] = services_summary.get(service_name, 0) + 1
        
        # Résumé des vulnérabilités
        vulnerabilities_summary = {}
        for device in devices:
            for vuln in device.vulnerabilities:
                vuln_type = vuln.get('type', 'Unknown')
                vulnerabilities_summary[vuln_type] = vulnerabilities_summary.get(vuln_type, 0) + 1
        
        # Générer les recommandations
        recommendations = self.generate_recommendations(devices)
        
        # Créer le résultat
        result = AuditResult(
            network_range=network_range,
            devices_found=devices,
            total_devices=total_devices,
            vulnerable_devices=vulnerable_devices,
            high_risk_devices=high_risk_devices,
            services_summary=services_summary,
            vulnerabilities_summary=vulnerabilities_summary,
            scan_duration=time.time() - start_time,
            timestamp=datetime.now(),
            recommendations=recommendations
        )
        
        # Sauvegarder le résultat de l'audit
        self.save_audit_result(result)
        
        logger.info(f"Audit terminé en {result.scan_duration:.2f}s")
        return result
    
    def generate_recommendations(self, devices: List[NetworkDevice]) -> List[str]:
        """Générer des recommandations de sécurité"""
        recommendations = []
        
        # Analyser les vulnérabilités communes
        all_vulns = []
        for device in devices:
            all_vulns.extend(device.vulnerabilities)
        
        # Recommandations générales
        if any('Default' in vuln.get('type', '') for vuln in all_vulns):
            recommendations.append("🔑 Changer TOUS les mots de passe par défaut sur l'ensemble des équipements")
        
        if any(vuln.get('port') == 23 for vuln in all_vulns):
            recommendations.append("🚫 Désactiver le service Telnet et utiliser SSH à la place")
        
        if any(vuln.get('port') == 21 for vuln in all_vulns):
            recommendations.append("🔒 Sécuriser ou désactiver les services FTP, préférer SFTP/SCP")
        
        if any(vuln.get('port') == 161 for vuln in all_vulns):
            recommendations.append("📡 Configurer SNMP avec des community strings complexes ou migrer vers SNMPv3")
        
        if any(vuln.get('type') == 'Missing Security Headers' for vuln in all_vulns):
            recommendations.append("🛡️ Configurer les en-têtes de sécurité HTTP sur les serveurs web")
        
        # Recommandations basées sur les ports ouverts
        all_ports = set()
        for device in devices:
            all_ports.update(device.open_ports)
        
        if 3389 in all_ports:
            recommendations.append("🖥️ Restreindre l'accès RDP (port 3389) et utiliser l'authentification forte")
        
        if 445 in all_ports:
            recommendations.append("📁 Sécuriser les partages SMB et désactiver l'accès anonyme")
        
        if not recommendations:
            recommendations.append("✅ Aucune vulnérabilité critique détectée - Maintenir la surveillance")
        
        # Recommandations par niveau de risque
        high_risk_count = len([d for d in devices if d.risk_level in ['HIGH', 'CRITICAL']])
        if high_risk_count > 0:
            recommendations.insert(0, f"🚨 {high_risk_count} équipement(s) à haut risque nécessitent une action immédiate")
        
        return recommendations
    
    def save_device(self, device: NetworkDevice):
        """Sauvegarder un équipement dans la base"""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        
        cursor.execute('''
            INSERT OR REPLACE INTO network_devices 
            (ip_address, hostname, mac_address, vendor, device_type, os_detection,
             open_ports, services, vulnerabilities, risk_score, risk_level, last_seen)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        ''', (
            device.ip_address,
            device.hostname,
            device.mac_address,
            device.vendor,
            device.device_type,
            device.os_detection,
            json.dumps(device.open_ports),
            json.dumps(device.services),
            json.dumps(device.vulnerabilities),
            device.risk_score,
            device.risk_level,
            device.last_seen.isoformat()
        ))
        
        conn.commit()
        conn.close()
    
    def save_audit_result(self, result: AuditResult):
        """Sauvegarder le résultat d'audit"""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        
        cursor.execute('''
            INSERT INTO audit_results 
            (network_range, devices_found, vulnerable_devices, high_risk_devices,
             services_summary, vulnerabilities_summary, scan_duration, timestamp, recommendations)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        ''', (
            result.network_range,
            result.total_devices,
            result.vulnerable_devices,
            result.high_risk_devices,
            json.dumps(result.services_summary),
            json.dumps(result.vulnerabilities_summary),
            result.scan_duration,
            result.timestamp.isoformat(),
            json.dumps(result.recommendations)
        ))
        
        conn.commit()
        conn.close()
    
    def get_audit_statistics(self) -> Dict[str, Any]:
        """Obtenir les statistiques des audits"""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        
        # Statistiques générales
        cursor.execute('SELECT COUNT(*) FROM audit_results')
        total_audits = cursor.fetchone()[0]
        
        cursor.execute('SELECT AVG(devices_found) FROM audit_results')
        avg_devices = cursor.fetchone()[0] or 0
        
        cursor.execute('SELECT AVG(vulnerable_devices) FROM audit_results')
        avg_vulnerable = cursor.fetchone()[0] or 0
        
        # Top des services trouvés
        cursor.execute('''
            SELECT services_summary FROM audit_results 
            WHERE services_summary IS NOT NULL
        ''')
        
        all_services = {}
        for row in cursor.fetchall():
            try:
                services = json.loads(row[0])
                for service, count in services.items():
                    all_services[service] = all_services.get(service, 0) + count
            except:
                continue
        
        top_services = sorted(all_services.items(), key=lambda x: x[1], reverse=True)[:10]
        
        # Top des vulnérabilités
        cursor.execute('''
            SELECT vulnerabilities_summary FROM audit_results 
            WHERE vulnerabilities_summary IS NOT NULL
        ''')
        
        all_vulns = {}
        for row in cursor.fetchall():
            try:
                vulns = json.loads(row[0])
                for vuln_type, count in vulns.items():
                    all_vulns[vuln_type] = all_vulns.get(vuln_type, 0) + count
            except:
                continue
        
        top_vulnerabilities = sorted(all_vulns.items(), key=lambda x: x[1], reverse=True)[:10]
        
        # Équipements par niveau de risque
        cursor.execute('''
            SELECT risk_level, COUNT(*) 
            FROM network_devices 
            GROUP BY risk_level
        ''')
        risk_levels = dict(cursor.fetchall())
        
        conn.close()
        
        return {
            'total_audits': total_audits,
            'avg_devices': avg_devices,
            'avg_vulnerable': avg_vulnerable,
            'top_services': top_services,
            'top_vulnerabilities': top_vulnerabilities,
            'risk_levels': risk_levels
        }
    
    def generate_report(self, audit_result: AuditResult = None, format: str = 'json') -> str:
        """Générer un rapport d'audit"""
        if audit_result:
            # Rapport pour un audit spécifique
            if format == 'json':
                return json.dumps(asdict(audit_result), indent=2, default=str)
            elif format == 'html':
                return self.generate_html_report(audit_result)
            else:
                return str(asdict(audit_result))
        else:
            # Rapport de statistiques générales
            stats = self.get_audit_statistics()
            if format == 'json':
                return json.dumps(stats, indent=2, default=str)
            elif format == 'html':
                return self.generate_stats_html_report(stats)
            else:
                return str(stats)
    
    def generate_html_report(self, result: AuditResult) -> str:
        """Générer un rapport HTML pour un audit"""
        html = f"""
        <!DOCTYPE html>
        <html>
        <head>
            <title>Rapport d'Audit Réseau - {result.network_range}</title>
            <style>
                body {{ font-family: Arial, sans-serif; margin: 20px; background-color: #f5f5f5; }}
                .header {{ background: linear-gradient(135deg, #667eea 0%, #764ba2 100%); color: white; padding: 30px; text-align: center; border-radius: 10px; }}
                .stats {{ display: flex; justify-content: space-around; margin: 30px 0; }}
                .stat-box {{ background: white; padding: 25px; border-radius: 10px; text-align: center; box-shadow: 0 4px 6px rgba(0,0,0,0.1); min-width: 120px; }}
                .stat-number {{ font-size: 2.5em; font-weight: bold; color: #667eea; }}
                .devices {{ margin: 20px 0; }}
                .device {{ background: white; margin: 10px 0; padding: 20px; border-radius: 10px; box-shadow: 0 2px 4px rgba(0,0,0,0.1); }}
                .device-header {{ display: flex; justify-content: space-between; align-items: center; }}
                .risk-critical {{ border-left: 5px solid #dc3545; }}
                .risk-high {{ border-left: 5px solid #fd7e14; }}
                .risk-medium {{ border-left: 5px solid #ffc107; }}
                .risk-low {{ border-left: 5px solid #28a745; }}
                .risk-safe {{ border-left: 5px solid #6c757d; }}
                .risk-badge {{ padding: 5px 15px; border-radius: 20px; color: white; font-weight: bold; }}
                .risk-critical-bg {{ background-color: #dc3545; }}
                .risk-high-bg {{ background-color: #fd7e14; }}
                .risk-medium-bg {{ background-color: #ffc107; color: black; }}
                .risk-low-bg {{ background-color: #28a745; }}
                .risk-safe-bg {{ background-color: #6c757d; }}
                .ports {{ margin: 10px 0; }}
                .port {{ display: inline-block; background: #e9ecef; padding: 5px 10px; margin: 2px; border-radius: 5px; font-size: 0.9em; }}
                .vulnerabilities {{ margin: 15px 0; }}
                .vulnerability {{ background: #f8d7da; padding: 10px; margin: 5px 0; border-radius: 5px; border-left: 4px solid #dc3545; }}
                .recommendations {{ background: white; padding: 25px; border-radius: 10px; margin: 20px 0; box-shadow: 0 2px 4px rgba(0,0,0,0.1); }}
                .recommendation {{ background: #d1ecf1; padding: 15px; margin: 10px 0; border-radius: 8px; border-left: 4px solid #17a2b8; }}
                table {{ width: 100%; border-collapse: collapse; background: white; border-radius: 10px; overflow: hidden; box-shadow: 0 2px 4px rgba(0,0,0,0.1); }}
                th, td {{ padding: 12px; text-align: left; border-bottom: 1px solid #dee2e6; }}
                th {{ background-color: #495057; color: white; }}
                .footer {{ text-align: center; margin: 30px 0; color: #6c757d; }}
            </style>
        </head>
        <body>
            <div class="header">
                <h1>🌐 Rapport d'Audit Sécurité Réseau</h1>
                <p><strong>Réseau analysé:</strong> {result.network_range}</p>
                <p><strong>Date:</strong> {result.timestamp.strftime('%Y-%m-%d %H:%M:%S')}</p>
                <p><strong>Durée:</strong> {result.scan_duration:.2f} secondes</p>
            </div>
            
            <div class="stats">
                <div class="stat-box">
                    <div class="stat-number">{result.total_devices}</div>
                    <div>Équipements</div>
                </div>
                <div class="stat-box">
                    <div class="stat-number">{result.vulnerable_devices}</div>
                    <div>Vulnérables</div>
                </div>
                <div class="stat-box">
                    <div class="stat-number">{result.high_risk_devices}</div>
                    <div>Haut Risque</div>
                </div>
                <div class="stat-box">
                    <div class="stat-number">{len(result.services_summary)}</div>
                    <div>Services</div>
                </div>
            </div>
        """
        
        # Ajouter les équipements
        if result.devices_found:
            html += '<h2>📋 Équipements Découverts</h2><div class="devices">'
            
            for device in result.devices_found:
                risk_class = f"risk-{device.risk_level.lower()}"
                risk_badge_class = f"risk-{device.risk_level.lower()}-bg"
                
                html += f'''
                <div class="device {risk_class}">
                    <div class="device-header">
                        <h3>{device.ip_address}</h3>
                        <span class="risk-badge {risk_badge_class}">{device.risk_level}</span>
                    </div>
                    <p><strong>Hostname:</strong> {device.hostname}</p>
                    <p><strong>MAC:</strong> {device.mac_address} ({device.vendor})</p>
                    <p><strong>OS:</strong> {device.os_detection}</p>
                    <p><strong>Score de risque:</strong> {device.risk_score:.1f}/100</p>
                '''
                
                if device.open_ports:
                    html += '<div class="ports"><strong>Ports ouverts:</strong><br>'
                    for port in device.open_ports:
                        service = device.services.get(port, 'unknown')
                        html += f'<span class="port">{port} ({service})</span>'
                    html += '</div>'
                
                if device.vulnerabilities:
                    html += '<div class="vulnerabilities"><strong>Vulnérabilités:</strong>'
                    for vuln in device.vulnerabilities:
                        html += f'''
                        <div class="vulnerability">
                            <strong>{vuln.get('type', 'Unknown')} - {vuln.get('severity', 'Unknown')}</strong><br>
                            {vuln.get('description', 'Pas de description')}
                        </div>
                        '''
                    html += '</div>'
                
                html += '</div>'
            
            html += '</div>'
        
        # Ajouter les recommandations
        if result.recommendations:
            html += '<div class="recommendations"><h2>💡 Recommandations</h2>'
            for i, rec in enumerate(result.recommendations, 1):
                html += f'<div class="recommendation">{i}. {rec}</div>'
            html += '</div>'
        
        # Résumé des services
        if result.services_summary:
            html += '''
            <h2>📊 Résumé des Services</h2>
            <table>
                <tr><th>Service</th><th>Nombre d'instances</th></tr>
            '''
            for service, count in sorted(result.services_summary.items(), key=lambda x: x[1], reverse=True):
                html += f'<tr><td>{service}</td><td>{count}</td></tr>'
            html += '</table>'
        
        html += '''
            <div class="footer">
                <p>Rapport généré par l'Auditeur de Sécurité Réseau - Projet 12</p>
            </div>
        </body>
        </html>
        '''
        
        return html
    
    def generate_stats_html_report(self, stats: Dict[str, Any]) -> str:
        """Générer un rapport HTML des statistiques"""
        html = f"""
        <!DOCTYPE html>
        <html>
        <head>
            <title>Statistiques d'Audit Réseau</title>
            <style>
                body {{ font-family: Arial, sans-serif; margin: 20px; background-color: #f5f5f5; }}
                .header {{ background: linear-gradient(135deg, #667eea 0%, #764ba2 100%); color: white; padding: 30px; text-align: center; border-radius: 10px; }}
                .stats {{ display: flex; justify-content: space-around; margin: 30px 0; }}
                .stat-box {{ background: white; padding: 25px; border-radius: 10px; text-align: center; box-shadow: 0 4px 6px rgba(0,0,0,0.1); min-width: 120px; }}
                .stat-number {{ font-size: 2.5em; font-weight: bold; color: #667eea; }}
                table {{ width: 100%; border-collapse: collapse; background: white; border-radius: 10px; overflow: hidden; box-shadow: 0 2px 4px rgba(0,0,0,0.1); margin: 20px 0; }}
                th, td {{ padding: 12px; text-align: left; border-bottom: 1px solid #dee2e6; }}
                th {{ background-color: #495057; color: white; }}
            </style>
        </head>
        <body>
            <div class="header">
                <h1>📊 Statistiques d'Audit Réseau</h1>
                <p>Généré le {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}</p>
            </div>
            
            <div class="stats">
                <div class="stat-box">
                    <div class="stat-number">{stats['total_audits']}</div>
                    <div>Audits Réalisés</div>
                </div>
                <div class="stat-box">
                    <div class="stat-number">{stats['avg_devices']:.1f}</div>
                    <div>Équipements Moy.</div>
                </div>
                <div class="stat-box">
                    <div class="stat-number">{stats['avg_vulnerable']:.1f}</div>
                    <div>Vulnérables Moy.</div>
                </div>
            </div>
            
            <h2>🔝 Top Services Détectés</h2>
            <table>
                <tr><th>Service</th><th>Occurrences</th></tr>
        """
        
        for service, count in stats['top_services']:
            html += f'<tr><td>{service}</td><td>{count}</td></tr>'
        
        html += '''
            </table>
            
            <h2>🚨 Top Vulnérabilités</h2>
            <table>
                <tr><th>Type de Vulnérabilité</th><th>Occurrences</th></tr>
        '''
        
        for vuln_type, count in stats['top_vulnerabilities']:
            html += f'<tr><td>{vuln_type}</td><td>{count}</td></tr>'
        
        html += '''
            </table>
            
            <h2>⚠️ Répartition par Niveau de Risque</h2>
            <table>
                <tr><th>Niveau de Risque</th><th>Nombre d'Équipements</th></tr>
        '''
        
        for risk_level, count in stats['risk_levels'].items():
            html += f'<tr><td>{risk_level}</td><td>{count}</td></tr>'
        
        html += '</table></body></html>'
        
        return html

def print_audit_result(result: AuditResult, detailed: bool = False):
    """Afficher les résultats de l'audit"""
    # Couleurs selon le niveau de risque
    colors = {
        'SAFE': Fore.GREEN,
        'LOW': Fore.YELLOW,
        'MEDIUM': Fore.YELLOW,
        'HIGH': Fore.RED,
        'CRITICAL': Fore.RED + Style.BRIGHT
    }
    
    print(f"\n{Fore.CYAN}{'='*80}{Style.RESET_ALL}")
    print(f"{Fore.CYAN}🌐 AUDIT SÉCURITÉ RÉSEAU{Style.RESET_ALL}")
    print(f"{Fore.CYAN}{'='*80}{Style.RESET_ALL}")
    
    print(f"🎯 Réseau analysé: {result.network_range}")
    print(f"📅 Date d'audit: {result.timestamp.strftime('%Y-%m-%d %H:%M:%S')}")
    print(f"⏱️  Durée: {result.scan_duration:.2f} secondes")
    print(f"🔍 Équipements découverts: {result.total_devices}")
    print(f"⚠️  Équipements vulnérables: {result.vulnerable_devices}")
    print(f"🚨 Équipements haut risque: {result.high_risk_devices}")
    
    if detailed and result.devices_found:
        print(f"\n{Fore.CYAN}📋 ÉQUIPEMENTS DÉTECTÉS{Style.RESET_ALL}")
        device_table = []
        
        for device in result.devices_found:
            color = colors.get(device.risk_level, Fore.WHITE)
            ports_str = ', '.join(map(str, device.open_ports[:5]))  # Limiter à 5 ports
            if len(device.open_ports) > 5:
                ports_str += '...'
            
            device_table.append([
                device.ip_address,
                device.hostname,
                device.os_detection,
                f"{color}{device.risk_level}{Style.RESET_ALL}",
                f"{device.risk_score:.1f}",
                ports_str,
                len(device.vulnerabilities)
            ])
        
        print(tabulate(
            device_table,
            headers=['IP', 'Hostname', 'OS', 'Risque', 'Score', 'Ports', 'Vulns'],
            tablefmt='grid'
        ))
        
        # Afficher les vulnérabilités critiques
        critical_vulns = []
        for device in result.devices_found:
            for vuln in device.vulnerabilities:
                if vuln.get('severity') in ['CRITICAL', 'HIGH']:
                    critical_vulns.append({
                        'ip': device.ip_address,
                        'type': vuln.get('type', 'Unknown'),
                        'severity': vuln.get('severity', 'Unknown'),
                        'description': vuln.get('description', 'Pas de description')
                    })
        
        if critical_vulns:
            print(f"\n{Fore.RED}🚨 VULNÉRABILITÉS CRITIQUES{Style.RESET_ALL}")
            vuln_table = []
            for vuln in critical_vulns:
                color = Fore.RED if vuln['severity'] == 'CRITICAL' else Fore.YELLOW
                vuln_table.append([
                    vuln['ip'],
                    vuln['type'],
                    f"{color}{vuln['severity']}{Style.RESET_ALL}",
                    vuln['description'][:60] + "..." if len(vuln['description']) > 60 else vuln['description']
                ])
            
            print(tabulate(
                vuln_table,
                headers=['IP', 'Type', 'Sévérité', 'Description'],
                tablefmt='grid'
            ))
    
    # Afficher le résumé des services
    if result.services_summary:
        print(f"\n{Fore.CYAN}📊 SERVICES DÉTECTÉS{Style.RESET_ALL}")
        services_table = []
        for service, count in sorted(result.services_summary.items(), key=lambda x: x[1], reverse=True):
            services_table.append([service, count])
        
        print(tabulate(services_table, headers=['Service', 'Instances'], tablefmt='grid'))
    
    # Afficher les recommandations
    if result.recommendations:
        print(f"\n{Fore.GREEN}💡 RECOMMANDATIONS{Style.RESET_ALL}")
        for i, rec in enumerate(result.recommendations, 1):
            print(f"  {i}. {rec}")

def main():
    """Fonction principale"""
    parser = argparse.ArgumentParser(description='🌐 Auditeur de Sécurité Réseau')
    parser.add_argument('--network', '-n', help='Réseau à auditer (ex: 192.168.1.0/24)')
    parser.add_argument('--ports', '-p', help='Ports à scanner (ex: 1-1000 ou 22,80,443)')
    parser.add_argument('--detailed', '-d', action='store_true', help='Affichage détaillé')
    parser.add_argument('--output', '-o', help='Fichier de sortie pour le rapport')
    parser.add_argument('--format', choices=['json', 'html'], default='json', help='Format du rapport')
    parser.add_argument('--stats', '-s', action='store_true', help='Afficher les statistiques')
    parser.add_argument('--db', default='network_audit.db', help='Chemin de la base de données')
    parser.add_argument('--web', action='store_true', help='Lancer l\'interface web')
    parser.add_argument('--threads', '-t', type=int, default=10, help='Nombre de threads')
    
    args = parser.parse_args()
    
    # Initialiser l'auditeur
    auditor = NetworkAuditor(args.db)
    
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
                <title>Auditeur Sécurité Réseau</title>
                <style>
                    body { font-family: Arial, sans-serif; margin: 20px; background: #f5f5f5; }
                    .container { max-width: 1200px; margin: 0 auto; background: white; padding: 20px; border-radius: 10px; }
                    .header { background: linear-gradient(135deg, #667eea 0%, #764ba2 100%); color: white; padding: 20px; text-align: center; border-radius: 10px; margin-bottom: 20px; }
                    .form-group { margin: 15px 0; }
                    input[type="text"] { width: 300px; padding: 10px; margin: 10px; border: 1px solid #ddd; border-radius: 5px; }
                    button { padding: 10px 20px; margin: 10px; background: #667eea; color: white; border: none; border-radius: 5px; cursor: pointer; }
                    button:hover { background: #764ba2; }
                    .result { margin: 20px 0; padding: 20px; border: 1px solid #ddd; border-radius: 10px; }
                    .progress { display: none; text-align: center; padding: 20px; }
                    .stats { display: flex; gap: 20px; margin: 20px 0; }
                    .stat-box { background: #f8f9fa; padding: 15px; border-radius: 5px; text-align: center; flex: 1; }
                    .devices { max-height: 400px; overflow-y: auto; }
                    .device { background: #f8f9fa; margin: 10px 0; padding: 15px; border-radius: 5px; border-left: 4px solid #667eea; }
                    .risk-critical { border-left-color: #dc3545; }
                    .risk-high { border-left-color: #fd7e14; }
                    .risk-medium { border-left-color: #ffc107; }
                    .risk-low { border-left-color: #28a745; }
                    .risk-safe { border-left-color: #6c757d; }
                    .spinner { border: 4px solid #f3f3f3; border-top: 4px solid #667eea; border-radius: 50%; width: 40px; height: 40px; animation: spin 2s linear infinite; margin: 20px auto; }
                    @keyframes spin { 0% { transform: rotate(0deg); } 100% { transform: rotate(360deg); } }
                </style>
            </head>
            <body>
                <div class="container">
                    <div class="header">
                        <h1>🌐 Auditeur de Sécurité Réseau</h1>
                        <p>Analyse complète de la sécurité de votre infrastructure réseau</p>
                    </div>
                    
                    <form id="auditForm">
                        <div class="form-group">
                            <label>Réseau à auditer:</label><br>
                            <input type="text" id="network" placeholder="192.168.1.0/24" required>
                        </div>
                        <div class="form-group">
                            <label>Ports (optionnel):</label><br>
                            <input type="text" id="ports" placeholder="22,80,443,3389">
                        </div>
                        <button type="submit">🔍 Démarrer l'Audit</button>
                    </form>
                    
                    <div id="progress" class="progress">
                        <div class="spinner"></div>
                        <p>Audit en cours... Cela peut prendre plusieurs minutes selon la taille du réseau.</p>
                    </div>
                    
                    <div id="result"></div>
                </div>
                
                <script>
                document.getElementById('auditForm').onsubmit = function(e) {
                    e.preventDefault();
                    const network = document.getElementById('network').value;
                    const ports = document.getElementById('ports').value;
                    
                    document.getElementById('progress').style.display = 'block';
                    document.getElementById('result').innerHTML = '';
                    
                    fetch('/audit', {
                        method: 'POST',
                        headers: {'Content-Type': 'application/json'},
                        body: JSON.stringify({network: network, ports: ports})
                    })
                    .then(response => response.json())
                    .then(data => {
                        document.getElementById('progress').style.display = 'none';
                        
                        if (data.error) {
                            document.getElementById('result').innerHTML = `<div class="result"><h3>Erreur</h3><p>${data.error}</p></div>`;
                            return;
                        }
                        
                        let devicesHtml = '';
                        if (data.devices && data.devices.length > 0) {
                            devicesHtml = '<div class="devices"><h3>Équipements Découverts</h3>';
                            data.devices.forEach(device => {
                                const riskClass = `risk-${device.risk_level.toLowerCase()}`;
                                devicesHtml += `
                                    <div class="device ${riskClass}">
                                        <strong>${device.ip_address}</strong> - ${device.hostname}<br>
                                        <small>OS: ${device.os_detection} | Risque: ${device.risk_level} (${device.risk_score}/100)</small><br>
                                        <small>Ports: ${device.open_ports.join(', ')}</small>
                                        ${device.vulnerabilities.length > 0 ? `<br><small style="color:red;">⚠️ ${device.vulnerabilities.length} vulnérabilité(s)</small>` : ''}
                                    </div>
                                `;
                            });
                            devicesHtml += '</div>';
                        }
                        
                        let recommendationsHtml = '';
                        if (data.recommendations && data.recommendations.length > 0) {
                            recommendationsHtml = '<h3>💡 Recommandations</h3><ul>';
                            data.recommendations.forEach(rec => {
                                recommendationsHtml += `<li>${rec}</li>`;
                            });
                            recommendationsHtml += '</ul>';
                        }
                        
                        document.getElementById('result').innerHTML = `
                            <div class="result">
                                <h3>📊 Résultats de l'Audit - ${data.network_range}</h3>
                                <div class="stats">
                                    <div class="stat-box">
                                        <h4>Équipements</h4>
                                        <h2>${data.total_devices}</h2>
                                    </div>
                                    <div class="stat-box">
                                        <h4>Vulnérables</h4>
                                        <h2>${data.vulnerable_devices}</h2>
                                    </div>
                                    <div class="stat-box">
                                        <h4>Haut Risque</h4>
                                        <h2>${data.high_risk_devices}</h2>
                                    </div>
                                    <div class="stat-box">
                                        <h4>Durée</h4>
                                        <h2>${data.scan_duration.toFixed(1)}s</h2>
                                    </div>
                                </div>
                                ${devicesHtml}
                                ${recommendationsHtml}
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
        
        @app.route('/audit', methods=['POST'])
        def audit():
            try:
                data = request.json
                network = data['network']
                ports = data.get('ports', '')
                
                # Valider le réseau
                try:
                    IPNetwork(network)
                except:
                    return jsonify({'error': 'Format de réseau invalide'})
                
                result = auditor.audit_network(network, ports if ports else None)
                
                return jsonify({
                    'network_range': result.network_range,
                    'total_devices': result.total_devices,
                    'vulnerable_devices': result.vulnerable_devices,
                    'high_risk_devices': result.high_risk_devices,
                    'scan_duration': result.scan_duration,
                    'devices': [
                        {
                            'ip_address': d.ip_address,
                            'hostname': d.hostname,
                            'os_detection': d.os_detection,
                            'risk_level': d.risk_level,
                            'risk_score': d.risk_score,
                            'open_ports': d.open_ports,
                            'vulnerabilities': d.vulnerabilities
                        } for d in result.devices_found
                    ],
                    'recommendations': result.recommendations
                })
            except Exception as e:
                return jsonify({'error': str(e)})
        
        print("🌐 Interface web lancée sur http://localhost:5000")
        app.run(debug=True, host='0.0.0.0')
        return
    
    # Afficher les statistiques
    if args.stats:
        stats = auditor.get_audit_statistics()
        print(f"\n{Fore.CYAN}📊 STATISTIQUES D'AUDIT{Style.RESET_ALL}")
        print(f"Total des audits: {stats['total_audits']}")
        print(f"Équipements moyens par audit: {stats['avg_devices']:.1f}")
        print(f"Équipements vulnérables moyens: {stats['avg_vulnerable']:.1f}")
        
        if stats['top_services']:
            print(f"\n{Fore.CYAN}🔝 TOP SERVICES:{Style.RESET_ALL}")
            for service, count in stats['top_services'][:5]:
                print(f"  {service}: {count}")
        
        if stats['top_vulnerabilities']:
            print(f"\n{Fore.CYAN}🚨 TOP VULNÉRABILITÉS:{Style.RESET_ALL}")
            for vuln_type, count in stats['top_vulnerabilities'][:5]:
                print(f"  {vuln_type}: {count}")
        
        if args.output:
            report = auditor.generate_report(format=args.format)
            with open(args.output, 'w') as f:
                f.write(report)
            print(f"✅ Rapport sauvegardé: {args.output}")
        
        return
    
    # Auditer un réseau
    if args.network:
        try:
            # Valider le format réseau
            IPNetwork(args.network)
            
            result = auditor.audit_network(args.network, args.ports)
            print_audit_result(result, args.detailed)
            
            if args.output:
                report = auditor.generate_report(result, args.format)
                with open(args.output, 'w') as f:
                    f.write(report)
                print(f"✅ Rapport sauvegardé: {args.output}")
        
        except Exception as e:
            print(f"❌ Erreur lors de l'audit: {str(e)}")
            sys.exit(1)
        
        return
    
    # Afficher l'aide si aucune option
    parser.print_help()

if __name__ == '__main__':
    main()