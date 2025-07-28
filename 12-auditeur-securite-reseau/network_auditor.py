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
                if self.nm[host].state() == 'up':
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