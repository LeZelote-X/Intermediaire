#!/usr/bin/env python3
"""
Tests exhaustifs pour l'Auditeur de Sécurité Réseau - Projet 12
Tests complets de toutes les fonctionnalités
"""

import os
import sys
import json
import sqlite3
import tempfile
import time
import unittest
from unittest.mock import Mock, patch, MagicMock
from datetime import datetime
import ipaddress

# Ajouter le répertoire du projet au path
sys.path.insert(0, '/app/12-auditeur-securite-reseau')

from network_auditor import (
    NetworkAuditor, NetworkDevice, ServiceVulnerability, AuditResult,
    print_audit_result, main
)

class TestNetworkAuditor(unittest.TestCase):
    """Tests exhaustifs de l'auditeur réseau"""
    
    def setUp(self):
        """Configuration des tests"""
        # Créer une base temporaire pour les tests
        self.temp_db = tempfile.NamedTemporaryFile(suffix='.db', delete=False)
        self.temp_db.close()
        self.auditor = NetworkAuditor(self.temp_db.name)
        
    def tearDown(self):
        """Nettoyage après tests"""
        if os.path.exists(self.temp_db.name):
            os.unlink(self.temp_db.name)
    
    def test_1_database_initialization(self):
        """Test 1: Initialisation de la base de données"""
        print("🗄️ Test 1: Initialisation de la base de données")
        print("-" * 50)
        
        conn = sqlite3.connect(self.auditor.db_path)
        cursor = conn.cursor()
        
        # Vérifier les tables
        tables = ['network_devices', 'service_vulnerabilities', 'audit_results', 'port_scans']
        cursor.execute("SELECT name FROM sqlite_master WHERE type='table'")
        existing_tables = [row[0] for row in cursor.fetchall()]
        
        for table in tables:
            self.assertIn(table, existing_tables, f"Table {table} manquante")
            print(f"   ✅ Table {table} créée")
        
        # Vérifier les vulnérabilités d'exemple
        cursor.execute('SELECT COUNT(*) FROM service_vulnerabilities')
        vuln_count = cursor.fetchone()[0]
        self.assertGreaterEqual(vuln_count, 5, "Pas assez de vulnérabilités d'exemple")
        print(f"   ✅ {vuln_count} vulnérabilités d'exemple chargées")
        
        conn.close()
        print("✅ Initialisation base de données validée")
        return True
    
    def test_2_network_discovery(self):
        """Test 2: Découverte d'équipements réseau"""
        print("\n🔍 Test 2: Découverte d'équipements réseau")
        print("-" * 50)
        
        # Mock nmap pour simuler la découverte
        with patch.object(self.auditor, 'nm') as mock_nm:
            mock_nm.scan.return_value = None
            mock_nm.all_hosts.return_value = ['192.168.1.1', '192.168.1.100']
            
            # Configurer les mocks pour chaque host
            mock_host_1 = {
                'state': lambda: 'up',
                'hostnames': [{'name': 'gateway.local'}],
                'addresses': {'mac': '00:50:56:C0:00:01'}
            }
            mock_host_2 = {
                'state': lambda: 'up',
                'hostnames': [{'name': 'server.local'}],
                'addresses': {'mac': '00:0C:29:12:34:56'}
            }
            
            mock_nm.__getitem__.side_effect = lambda ip: mock_host_1 if ip == '192.168.1.1' else mock_host_2
            
            devices = self.auditor.discover_network_devices('192.168.1.0/24')
            
            self.assertEqual(len(devices), 2, "Nombre d'équipements incorrect")
            self.assertEqual(devices[0].ip_address, '192.168.1.1')
            self.assertEqual(devices[0].hostname, 'gateway.local')
            self.assertEqual(devices[0].mac_address, '00:50:56:C0:00:01')
            
            print(f"   ✅ {len(devices)} équipements découverts")
            print(f"   ✅ Hostname résolu: {devices[0].hostname}")
            print(f"   ✅ MAC address détectée: {devices[0].mac_address}")
        
        print("✅ Découverte réseau validée")
        return True
    
    def test_3_vendor_detection(self):
        """Test 3: Détection de vendor MAC"""
        print("\n🏷️ Test 3: Détection de vendor MAC")
        print("-" * 50)
        
        test_cases = [
            ('00:50:56:C0:00:01', 'VMware'),
            ('08:00:27:12:34:56', 'VirtualBox'),
            ('00:0C:29:AB:CD:EF', 'VMware'),
            ('52:54:00:11:22:33', 'QEMU'),
            ('00:1B:21:44:55:66', 'Intel'),
            ('unknown:mac:addr', 'Unknown')
        ]
        
        for mac, expected_vendor in test_cases:
            vendor = self.auditor.get_vendor_from_mac(mac)
            self.assertEqual(vendor, expected_vendor, f"Vendor incorrect pour {mac}")
            print(f"   ✅ {mac} → {vendor}")
        
        print("✅ Détection vendor validée")
        return True
    
    def test_4_port_scanning(self):
        """Test 4: Scan de ports"""
        print("\n🔍 Test 4: Scan de ports")
        print("-" * 50)
        
        device = NetworkDevice(ip_address='192.168.1.100')
        
        with patch.object(self.auditor, 'nm') as mock_nm:
            # Simuler un scan de ports réussi
            mock_nm.scan.return_value = None
            mock_nm.all_hosts.return_value = ['192.168.1.100']
            
            mock_host_info = {
                'osmatch': [{'name': 'Linux 2.6.X'}],
                'tcp': {
                    22: {'state': 'open', 'name': 'ssh', 'version': 'OpenSSH 7.4'},
                    80: {'state': 'open', 'name': 'http', 'version': 'Apache 2.4'},
                    443: {'state': 'open', 'name': 'https', 'version': 'Apache 2.4'},
                    3306: {'state': 'open', 'name': 'mysql', 'version': '5.7.0'}
                }
            }
            
            mock_nm.__getitem__.return_value = mock_host_info
            
            updated_device = self.auditor.scan_device_ports(device)
            
            expected_ports = [22, 80, 443, 3306]
            self.assertEqual(sorted(updated_device.open_ports), expected_ports)
            self.assertEqual(updated_device.os_detection, 'Linux 2.6.X')
            self.assertIn('ssh', updated_device.services[22])
            self.assertIn('Apache', updated_device.services[80])
            
            print(f"   ✅ Ports ouverts détectés: {updated_device.open_ports}")
            print(f"   ✅ OS détecté: {updated_device.os_detection}")
            print(f"   ✅ Services identifiés: {len(updated_device.services)}")
        
        print("✅ Scan de ports validé")
        return True
    
    def test_5_ssh_credential_testing(self):
        """Test 5: Test d'identifiants SSH"""
        print("\n🔐 Test 5: Test d'identifiants SSH")
        print("-" * 50)
        
        # Test de connexion SSH réussie (mock)
        with patch('paramiko.SSHClient') as mock_ssh_class:
            mock_ssh = MagicMock()
            mock_ssh_class.return_value = mock_ssh
            mock_ssh.connect.return_value = None  # Connexion réussie
            
            result = self.auditor.test_ssh_login('192.168.1.100', 22, 'admin', 'admin')
            self.assertTrue(result, "Test SSH devrait réussir")
            print("   ✅ Connexion SSH avec identifiants par défaut détectée")
        
        # Test de connexion SSH échouée
        with patch('paramiko.SSHClient') as mock_ssh_class:
            mock_ssh = MagicMock()
            mock_ssh_class.return_value = mock_ssh
            mock_ssh.connect.side_effect = Exception("Connection failed")
            
            result = self.auditor.test_ssh_login('192.168.1.100', 22, 'wrong', 'wrong')
            self.assertFalse(result, "Test SSH devrait échouer")
            print("   ✅ Échec de connexion SSH avec mauvais identifiants")
        
        print("✅ Test identifiants SSH validé")
        return True
    
    def test_6_ftp_credential_testing(self):
        """Test 6: Test d'identifiants FTP"""
        print("\n📁 Test 6: Test d'identifiants FTP")
        print("-" * 50)
        
        # Mock du module ftplib
        with patch('ftplib.FTP') as mock_ftp_class:
            mock_ftp = MagicMock()
            mock_ftp_class.return_value = mock_ftp
            mock_ftp.connect.return_value = None
            mock_ftp.login.return_value = None  # Login réussi
            mock_ftp.quit.return_value = None
            
            result = self.auditor.test_ftp_login('192.168.1.100', 21, 'anonymous', '')
            self.assertTrue(result, "Test FTP anonyme devrait réussir")
            print("   ✅ Accès FTP anonyme détecté")
        
        # Test avec exception
        with patch('ftplib.FTP') as mock_ftp_class:
            mock_ftp_class.side_effect = Exception("FTP error")
            
            result = self.auditor.test_ftp_login('192.168.1.100', 21, 'admin', 'wrong')
            self.assertFalse(result, "Test FTP devrait échouer")
            print("   ✅ Échec de connexion FTP avec mauvais identifiants")
        
        print("✅ Test identifiants FTP validé")
        return True
    
    def test_7_web_interface_testing(self):
        """Test 7: Test d'interface web"""
        print("\n🌐 Test 7: Test d'interface web")
        print("-" * 50)
        
        device = NetworkDevice(ip_address='192.168.1.100', open_ports=[80, 443])
        
        # Mock des requêtes HTTP
        with patch('requests.get') as mock_get:
            # Simuler une page de login
            mock_response = Mock()
            mock_response.status_code = 200
            mock_response.text = '<html><form><input type="password"><input name="username"></form></html>'
            mock_response.headers = {}  # Aucun en-tête de sécurité
            mock_get.return_value = mock_response
            
            vulnerabilities = self.auditor.test_web_interface('192.168.1.100', 80)
            
            # Vérifier qu'une vulnérabilité d'en-têtes manquants est détectée
            header_vuln = next((v for v in vulnerabilities if 'Security Headers' in v.get('type', '')), None)
            self.assertIsNotNone(header_vuln, "Vulnérabilité d'en-têtes manquants non détectée")
            print(f"   ✅ {len(vulnerabilities)} vulnérabilité(s) web détectée(s)")
            
            if header_vuln:
                print(f"   ✅ En-têtes manquants: {header_vuln.get('description', '')}")
        
        print("✅ Test interface web validé")
        return True
    
    def test_8_risk_calculation(self):
        """Test 8: Calcul de score de risque"""
        print("\n⚠️ Test 8: Calcul de score de risque")
        print("-" * 50)
        
        # Équipement avec vulnérabilités critiques
        device = NetworkDevice(
            ip_address='192.168.1.100',
            open_ports=[21, 22, 23, 80, 443, 3389],  # 6 ports dont plusieurs critiques
            vulnerabilities=[
                {'type': 'SSH Default Credentials', 'severity': 'CRITICAL'},
                {'type': 'FTP Anonymous Access', 'severity': 'HIGH'},
                {'type': 'Telnet Enabled', 'severity': 'CRITICAL'}
            ]
        )
        
        score = self.auditor.calculate_risk_score(device)
        level = self.auditor.calculate_risk_level(score)
        
        # Score attendu: 6*2 (ports) + 3*10 (ports critiques) + 25+15+25 (vulns) + 3*5 (insecure) = 12+30+65+15 = 122 → 100
        self.assertEqual(score, 100.0, f"Score de risque incorrect: {score}")
        self.assertEqual(level, 'CRITICAL', f"Niveau de risque incorrect: {level}")
        
        print(f"   ✅ Score calculé: {score}/100")
        print(f"   ✅ Niveau: {level}")
        
        # Équipement sécurisé
        safe_device = NetworkDevice(
            ip_address='192.168.1.10',
            open_ports=[443],  # Seul HTTPS
            vulnerabilities=[]
        )
        
        safe_score = self.auditor.calculate_risk_score(safe_device)
        safe_level = self.auditor.calculate_risk_level(safe_score)
        
        self.assertLess(safe_score, 20.0, "Équipement sécurisé devrait avoir un score faible")
        self.assertEqual(safe_level, 'SAFE', f"Niveau devrait être SAFE: {safe_level}")
        
        print(f"   ✅ Équipement sécurisé - Score: {safe_score}, Niveau: {safe_level}")
        
        print("✅ Calcul de risque validé")
        return True
    
    def test_9_vulnerability_database(self):
        """Test 9: Base de données des vulnérabilités"""
        print("\n🛡️ Test 9: Base de données des vulnérabilités")
        print("-" * 50)
        
        conn = sqlite3.connect(self.auditor.db_path)
        cursor = conn.cursor()
        
        # Vérifier les vulnérabilités par service
        services_to_check = ['SSH', 'FTP', 'Telnet', 'HTTP', 'SNMP', 'SMB']
        
        for service in services_to_check:
            cursor.execute('SELECT * FROM service_vulnerabilities WHERE service_name = ?', (service,))
            vulns = cursor.fetchall()
            self.assertGreater(len(vulns), 0, f"Aucune vulnérabilité pour {service}")
            print(f"   ✅ {service}: {len(vulns)} vulnérabilité(s)")
        
        # Vérifier la structure des données
        cursor.execute('SELECT * FROM service_vulnerabilities LIMIT 1')
        vuln_sample = cursor.fetchone()
        self.assertIsNotNone(vuln_sample, "Aucune vulnérabilité en base")
        
        # Vérifier les champs requis
        expected_fields = ['service_name', 'port', 'vulnerability_type', 'severity']
        for i, field in enumerate(expected_fields, 1):  # Commence à 1 car id = 0
            self.assertIsNotNone(vuln_sample[i], f"Champ {field} manquant")
        
        conn.close()
        print("✅ Base de vulnérabilités validée")
        return True
    
    def test_10_device_analysis(self):
        """Test 10: Analyse de sécurité d'équipement"""
        print("\n🔬 Test 10: Analyse de sécurité d'équipement")
        print("-" * 50)
        
        device = NetworkDevice(
            ip_address='192.168.1.100',
            hostname='test-server',
            open_ports=[22, 80, 21]
        )
        
        # Mock des tests d'identifiants
        with patch.object(self.auditor, 'test_ssh_login', return_value=True), \
             patch.object(self.auditor, 'test_ftp_login', return_value=True), \
             patch.object(self.auditor, 'test_web_interface', return_value=[]):
            
            analyzed_device = self.auditor.analyze_device_security(device)
            
            # Vérifier qu'au moins une vulnérabilité est détectée
            self.assertGreater(len(analyzed_device.vulnerabilities), 0, 
                             "Aucune vulnérabilité détectée")
            
            # Vérifier que le score et le niveau sont calculés
            self.assertGreater(analyzed_device.risk_score, 0.0, 
                             "Score de risque non calculé")
            self.assertIsNotNone(analyzed_device.risk_level, 
                               "Niveau de risque non défini")
            
            print(f"   ✅ {len(analyzed_device.vulnerabilities)} vulnérabilité(s) détectée(s)")
            print(f"   ✅ Score de risque: {analyzed_device.risk_score}")
            print(f"   ✅ Niveau de risque: {analyzed_device.risk_level}")
        
        print("✅ Analyse de sécurité validée")
        return True
    
    def test_11_audit_workflow(self):
        """Test 11: Workflow complet d'audit"""
        print("\n🔄 Test 11: Workflow complet d'audit")
        print("-" * 50)
        
        # Mock toutes les étapes de l'audit
        with patch.object(self.auditor, 'discover_network_devices') as mock_discover, \
             patch.object(self.auditor, 'scan_device_ports') as mock_scan, \
             patch.object(self.auditor, 'analyze_device_security') as mock_analyze:
            
            # Simuler la découverte
            mock_devices = [
                NetworkDevice(ip_address='192.168.1.1', hostname='gateway'),
                NetworkDevice(ip_address='192.168.1.100', hostname='server')
            ]
            mock_discover.return_value = mock_devices
            
            # Simuler le scan de ports
            def mock_scan_side_effect(device, port_range=None):
                device.open_ports = [22, 80] if 'server' in device.hostname else [80]
                device.services = {22: 'ssh', 80: 'http'} if 'server' in device.hostname else {80: 'http'}
                return device
            
            mock_scan.side_effect = mock_scan_side_effect
            
            # Simuler l'analyse de sécurité
            def mock_analyze_side_effect(device):
                device.vulnerabilities = [{'type': 'Test Vuln', 'severity': 'MEDIUM'}]
                device.risk_score = 45.0
                device.risk_level = 'MEDIUM'
                return device
            
            mock_analyze.side_effect = mock_analyze_side_effect
            
            # Lancer l'audit
            result = self.auditor.audit_network('192.168.1.0/24')
            
            # Vérifications
            self.assertEqual(result.total_devices, 2, "Nombre d'équipements incorrect")
            self.assertEqual(result.vulnerable_devices, 2, "Nombre d'équipements vulnérables incorrect")
            self.assertGreater(result.scan_duration, 0, "Durée de scan non mesurée")
            self.assertIsInstance(result.timestamp, datetime, "Timestamp manquant")
            self.assertGreater(len(result.recommendations), 0, "Aucune recommandation générée")
            
            print(f"   ✅ {result.total_devices} équipements audités")
            print(f"   ✅ {result.vulnerable_devices} équipements vulnérables")
            print(f"   ✅ Durée: {result.scan_duration:.2f}s")
            print(f"   ✅ {len(result.recommendations)} recommandation(s)")
        
        print("✅ Workflow d'audit validé")
        return True
    
    def test_12_recommendations_generation(self):
        """Test 12: Génération de recommandations"""
        print("\n💡 Test 12: Génération de recommandations")
        print("-" * 50)
        
        # Créer des équipements avec différentes vulnérabilités
        devices = [
            NetworkDevice(
                ip_address='192.168.1.1',
                open_ports=[23, 21],
                vulnerabilities=[
                    {'type': 'Default Telnet Credentials', 'port': 23},
                    {'type': 'Default FTP Credentials', 'port': 21}
                ]
            ),
            NetworkDevice(
                ip_address='192.168.1.2',
                open_ports=[161, 3389],
                vulnerabilities=[
                    {'type': 'Default SNMP Community', 'port': 161}
                ]
            )
        ]
        
        recommendations = self.auditor.generate_recommendations(devices)
        
        self.assertGreater(len(recommendations), 0, "Aucune recommandation générée")
        
        # Vérifier les recommandations spécifiques
        rec_text = ' '.join(recommendations)
        self.assertIn('Telnet', rec_text, "Recommandation Telnet manquante")
        self.assertIn('FTP', rec_text, "Recommandation FTP manquante")
        self.assertIn('SNMP', rec_text, "Recommandation SNMP manquante")
        
        for i, rec in enumerate(recommendations, 1):
            print(f"   ✅ Recommandation {i}: {rec[:60]}...")
        
        print("✅ Génération de recommandations validée")
        return True
    
    def test_13_data_persistence(self):
        """Test 13: Persistance des données"""
        print("\n💾 Test 13: Persistance des données")
        print("-" * 50)
        
        # Créer un équipement de test
        device = NetworkDevice(
            ip_address='192.168.1.200',
            hostname='test-device',
            mac_address='00:11:22:33:44:55',
            vendor='Test Vendor',
            os_detection='Test OS',
            open_ports=[80, 443],
            vulnerabilities=[{'type': 'Test Vuln', 'severity': 'LOW'}],
            risk_score=25.0,
            risk_level='LOW'
        )
        device.services = {80: 'http', 443: 'https'}
        
        # Sauvegarder l'équipement
        self.auditor.save_device(device)
        
        # Vérifier la sauvegarde
        conn = sqlite3.connect(self.auditor.db_path)
        cursor = conn.cursor()
        
        cursor.execute('SELECT * FROM network_devices WHERE ip_address = ?', (device.ip_address,))
        saved_device = cursor.fetchone()
        
        self.assertIsNotNone(saved_device, "Équipement non sauvegardé")
        self.assertEqual(saved_device[1], device.ip_address, "IP incorrecte")
        self.assertEqual(saved_device[2], device.hostname, "Hostname incorrect")
        
        # Vérifier les données JSON
        saved_ports = json.loads(saved_device[7])
        self.assertEqual(saved_ports, device.open_ports, "Ports mal sauvegardés")
        
        conn.close()
        print("   ✅ Équipement sauvegardé correctement")
        
        # Test de sauvegarde de résultat d'audit
        result = AuditResult(
            network_range='192.168.1.0/24',
            devices_found=[device],
            total_devices=1,
            vulnerable_devices=1,
            high_risk_devices=0,
            services_summary={'http': 1, 'https': 1},
            vulnerabilities_summary={'Test Vuln': 1},
            scan_duration=10.5,
            timestamp=datetime.now(),
            recommendations=['Test recommendation']
        )
        
        self.auditor.save_audit_result(result)
        
        # Vérifier la sauvegarde
        conn = sqlite3.connect(self.auditor.db_path)
        cursor = conn.cursor()
        cursor.execute('SELECT * FROM audit_results ORDER BY id DESC LIMIT 1')
        saved_result = cursor.fetchone()
        
        self.assertIsNotNone(saved_result, "Résultat d'audit non sauvegardé")
        self.assertEqual(saved_result[1], result.network_range, "Réseau incorrect")
        self.assertEqual(saved_result[2], result.total_devices, "Nombre d'équipements incorrect")
        
        conn.close()
        print("   ✅ Résultat d'audit sauvegardé correctement")
        
        print("✅ Persistance des données validée")
        return True
    
    def test_14_statistics_generation(self):
        """Test 14: Génération de statistiques"""
        print("\n📊 Test 14: Génération de statistiques")
        print("-" * 50)
        
        # Ajouter des données de test
        device1 = NetworkDevice(ip_address='192.168.1.1', risk_level='HIGH')
        device2 = NetworkDevice(ip_address='192.168.1.2', risk_level='MEDIUM')
        
        self.auditor.save_device(device1)
        self.auditor.save_device(device2)
        
        # Créer un résultat d'audit de test
        result = AuditResult(
            network_range='192.168.1.0/24',
            devices_found=[device1, device2],
            total_devices=2,
            vulnerable_devices=1,
            high_risk_devices=1,
            services_summary={'ssh': 2, 'http': 1},
            vulnerabilities_summary={'Default Credentials': 1},
            scan_duration=15.0,
            timestamp=datetime.now(),
            recommendations=['Test rec']
        )
        
        self.auditor.save_audit_result(result)
        
        # Générer les statistiques
        stats = self.auditor.get_audit_statistics()
        
        self.assertGreater(stats['total_audits'], 0, "Nombre d'audits incorrect")
        self.assertIn('risk_levels', stats, "Niveaux de risque manquants")
        self.assertIn('top_services', stats, "Top services manquant")
        
        print(f"   ✅ Audits totaux: {stats['total_audits']}")
        print(f"   ✅ Équipements moyens: {stats['avg_devices']:.1f}")
        print(f"   ✅ Niveaux de risque: {stats['risk_levels']}")
        
        print("✅ Génération de statistiques validée")
        return True
    
    def test_15_report_generation(self):
        """Test 15: Génération de rapports"""
        print("\n📄 Test 15: Génération de rapports")
        print("-" * 50)
        
        device = NetworkDevice(
            ip_address='192.168.1.100',
            hostname='test-server',
            open_ports=[22, 80],
            vulnerabilities=[{'type': 'Test Vuln', 'severity': 'MEDIUM'}],
            risk_score=45.0,
            risk_level='MEDIUM'
        )
        
        result = AuditResult(
            network_range='192.168.1.0/24',
            devices_found=[device],
            total_devices=1,
            vulnerable_devices=1,
            high_risk_devices=0,
            services_summary={'ssh': 1, 'http': 1},
            vulnerabilities_summary={'Test Vuln': 1},
            scan_duration=10.0,
            timestamp=datetime.now(),
            recommendations=['Secure the test vulnerability']
        )
        
        # Test rapport JSON
        json_report = self.auditor.generate_report(result, 'json')
        self.assertIsInstance(json_report, str, "Rapport JSON invalide")
        
        # Vérifier que c'est du JSON valide
        parsed_json = json.loads(json_report)
        self.assertEqual(parsed_json['network_range'], result.network_range)
        print("   ✅ Rapport JSON généré et valide")
        
        # Test rapport HTML
        html_report = self.auditor.generate_report(result, 'html')
        self.assertIsInstance(html_report, str, "Rapport HTML invalide")
        self.assertIn('<html>', html_report, "Structure HTML manquante")
        self.assertIn(result.network_range, html_report, "Données manquantes dans HTML")
        print("   ✅ Rapport HTML généré avec contenu")
        
        # Test rapport de statistiques
        stats_report = self.auditor.generate_report(format='json')
        self.assertIsInstance(stats_report, str, "Rapport de stats invalide")
        print("   ✅ Rapport de statistiques généré")
        
        print("✅ Génération de rapports validée")
        return True

def run_all_tests():
    """Lancer tous les tests"""
    print(f"{Fore.CYAN}{'='*80}{Style.RESET_ALL}")
    print(f"{Fore.CYAN}🧪 TESTS EXHAUSTIFS - AUDITEUR SÉCURITÉ RÉSEAU{Style.RESET_ALL}")
    print(f"{Fore.CYAN}{'='*80}{Style.RESET_ALL}")
    
    test_instance = TestNetworkAuditor()
    test_methods = [method for method in dir(test_instance) if method.startswith('test_')]
    
    passed = 0
    failed = 0
    
    for method_name in sorted(test_methods):
        try:
            test_instance.setUp()
            method = getattr(test_instance, method_name)
            method()
            passed += 1
        except Exception as e:
            print(f"❌ {method_name} ÉCHOUÉ: {str(e)}")
            failed += 1
        finally:
            test_instance.tearDown()
    
    print(f"\n{Fore.CYAN}📊 RÉSULTATS DES TESTS{Style.RESET_ALL}")
    print(f"✅ Tests réussis: {passed}")
    print(f"❌ Tests échoués: {failed}")
    print(f"📈 Taux de réussite: {(passed/(passed+failed)*100):.1f}%")
    
    return passed, failed

if __name__ == '__main__':
    from colorama import init, Fore, Style
    init(autoreset=True)
    
    # Lancer les tests
    passed, failed = run_all_tests()
    
    # Code de sortie
    sys.exit(0 if failed == 0 else 1)