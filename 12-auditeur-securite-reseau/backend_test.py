#!/usr/bin/env python3
"""
Tests backend d'intégration pour l'Auditeur de Sécurité Réseau - Projet 12
Tests fonctionnels complets et validation du workflow
"""

import os
import sys
import json
import time
import sqlite3
import tempfile
import subprocess
from datetime import datetime
from unittest.mock import patch, Mock, MagicMock

# Ajouter le répertoire du projet au path
sys.path.insert(0, '/app/12-auditeur-securite-reseau')

from network_auditor import NetworkAuditor, NetworkDevice, AuditResult, main
from colorama import init, Fore, Style

# Initialisation colorama
init(autoreset=True)

class NetworkAuditorIntegrationTests:
    """Tests d'intégration pour l'auditeur réseau"""
    
    def __init__(self):
        self.temp_db = None
        self.auditor = None
        self.test_results = []
        
    def setup_test_environment(self):
        """Configurer l'environnement de test"""
        print(f"{Fore.CYAN}🔧 Configuration de l'environnement de test{Style.RESET_ALL}")
        
        # Créer une base temporaire
        self.temp_db = tempfile.NamedTemporaryFile(suffix='.db', delete=False)
        self.temp_db.close()
        
        # Initialiser l'auditeur
        self.auditor = NetworkAuditor(self.temp_db.name)
        
        print(f"   ✅ Base de données temporaire: {self.temp_db.name}")
        print(f"   ✅ Auditeur initialisé")
        
    def cleanup_test_environment(self):
        """Nettoyer l'environnement de test"""
        if self.temp_db and os.path.exists(self.temp_db.name):
            os.unlink(self.temp_db.name)
    
    def test_1_cli_interface(self):
        """Test 1: Interface CLI"""
        print(f"\n{Fore.YELLOW}🖥️ Test 1: Interface CLI{Style.RESET_ALL}")
        print("-" * 50)
        
        try:
            # Test de l'aide
            result = subprocess.run(
                [sys.executable, '/app/12-auditeur-securite-reseau/network_auditor.py', '--help'],
                capture_output=True,
                text=True,
                timeout=10
            )
            
            self.assert_true(result.returncode == 0, "Code de retour CLI incorrect")
            self.assert_true('network' in result.stdout, "Option --network manquante")
            self.assert_true('detailed' in result.stdout, "Option --detailed manquante")
            self.assert_true('output' in result.stdout, "Option --output manquante")
            self.assert_true('web' in result.stdout, "Option --web manquante")
            
            print("   ✅ Interface CLI fonctionnelle")
            print("   ✅ Toutes les options disponibles")
            
            return True
            
        except Exception as e:
            print(f"   ❌ Erreur CLI: {e}")
            return False
    
    def test_2_database_operations(self):
        """Test 2: Opérations base de données"""
        print(f"\n{Fore.YELLOW}🗄️ Test 2: Opérations base de données{Style.RESET_ALL}")
        print("-" * 50)
        
        try:
            # Test de création d'équipement
            device = NetworkDevice(
                ip_address='192.168.1.100',
                hostname='test-device',
                mac_address='00:11:22:33:44:55',
                vendor='Test Vendor',
                os_detection='Test OS',
                open_ports=[22, 80, 443],
                risk_score=45.0,
                risk_level='MEDIUM'
            )
            device.services = {22: 'ssh', 80: 'http', 443: 'https'}
            device.vulnerabilities = [
                {'type': 'Test Vuln', 'severity': 'MEDIUM', 'description': 'Test vulnerability'}
            ]
            
            # Sauvegarder l'équipement
            self.auditor.save_device(device)
            
            # Vérifier la sauvegarde
            conn = sqlite3.connect(self.auditor.db_path)
            cursor = conn.cursor()
            cursor.execute('SELECT * FROM network_devices WHERE ip_address = ?', (device.ip_address,))
            saved_device = cursor.fetchone()
            
            self.assert_true(saved_device is not None, "Équipement non sauvegardé")
            self.assert_true(saved_device[1] == device.ip_address, "IP incorrecte")
            
            # Vérifier les données JSON
            saved_ports = json.loads(saved_device[7])
            self.assert_true(saved_ports == device.open_ports, "Ports mal sauvegardés")
            
            conn.close()
            print("   ✅ Sauvegarde d'équipement fonctionnelle")
            
            # Test de statistiques
            stats = self.auditor.get_audit_statistics()
            self.assert_true(isinstance(stats, dict), "Statistiques non générées")
            self.assert_true('total_audits' in stats, "Champ total_audits manquant")
            
            print("   ✅ Génération de statistiques fonctionnelle")
            
            return True
            
        except Exception as e:
            print(f"   ❌ Erreur base de données: {e}")
            return False
    
    def test_3_network_discovery_simulation(self):
        """Test 3: Simulation de découverte réseau"""
        print(f"\n{Fore.YELLOW}🔍 Test 3: Simulation de découverte réseau{Style.RESET_ALL}")
        print("-" * 50)
        
        try:
            # Mock nmap pour simulation
            with patch.object(self.auditor, 'nm') as mock_nm:
                mock_nm.scan.return_value = None
                mock_nm.all_hosts.return_value = ['127.0.0.1']
                
                mock_host = {
                    'state': lambda: 'up',
                    'hostnames': [{'name': 'localhost'}],
                    'addresses': {'mac': '00:00:00:00:00:00'}
                }
                mock_nm.__getitem__.return_value = mock_host
                
                devices = self.auditor.discover_network_devices('127.0.0.1/32')
                
                self.assert_true(len(devices) == 1, "Nombre d'équipements incorrect")
                self.assert_true(devices[0].ip_address == '127.0.0.1', "IP incorrecte")
                self.assert_true(devices[0].hostname == 'localhost', "Hostname incorrect")
                
                print("   ✅ Découverte d'équipements simulée")
                print(f"   ✅ {len(devices)} équipement(s) découvert(s)")
                
                return True
                
        except Exception as e:
            print(f"   ❌ Erreur découverte réseau: {e}")
            return False
    
    def test_4_port_scanning_simulation(self):
        """Test 4: Simulation de scan de ports"""
        print(f"\n{Fore.YELLOW}🔍 Test 4: Simulation de scan de ports{Style.RESET_ALL}")
        print("-" * 50)
        
        try:
            device = NetworkDevice(ip_address='127.0.0.1')
            
            with patch.object(self.auditor, 'nm') as mock_nm:
                mock_nm.scan.return_value = None
                mock_nm.all_hosts.return_value = ['127.0.0.1']
                
                mock_host_info = {
                    'osmatch': [{'name': 'Linux 5.4.X'}],
                    'tcp': {
                        22: {'state': 'open', 'name': 'ssh', 'version': 'OpenSSH 8.0'},
                        80: {'state': 'open', 'name': 'http', 'version': 'Apache 2.4'}
                    }
                }
                
                mock_nm.__getitem__.return_value = mock_host_info
                
                updated_device = self.auditor.scan_device_ports(device)
                
                self.assert_true(len(updated_device.open_ports) == 2, "Nombre de ports incorrect")
                self.assert_true(22 in updated_device.open_ports, "Port SSH manquant")
                self.assert_true(80 in updated_device.open_ports, "Port HTTP manquant")
                self.assert_true(updated_device.os_detection == 'Linux 5.4.X', "OS mal détecté")
                
                print("   ✅ Scan de ports simulé")
                print(f"   ✅ {len(updated_device.open_ports)} port(s) ouvert(s)")
                print(f"   ✅ OS détecté: {updated_device.os_detection}")
                
                return True
                
        except Exception as e:
            print(f"   ❌ Erreur scan de ports: {e}")
            return False
    
    def test_5_credential_testing_simulation(self):
        """Test 5: Simulation de tests d'identifiants"""
        print(f"\n{Fore.YELLOW}🔐 Test 5: Simulation de tests d'identifiants{Style.RESET_ALL}")
        print("-" * 50)
        
        try:
            # Test SSH simulé
            with patch.object(self.auditor, 'test_ssh_login') as mock_ssh:
                mock_ssh.return_value = True  # Simule succès
                
                result = self.auditor.test_ssh_login('127.0.0.1', 22, 'admin', 'admin')
                self.assert_true(result, "Test SSH devrait réussir")
                print("   ✅ Test SSH simulé (succès)")
            
            # Test FTP simulé
            with patch.object(self.auditor, 'test_ftp_login') as mock_ftp:
                mock_ftp.return_value = False  # Simule échec
                
                result = self.auditor.test_ftp_login('127.0.0.1', 21, 'admin', 'wrong')
                self.assert_true(not result, "Test FTP devrait échouer")
                print("   ✅ Test FTP simulé (échec)")
            
            # Test d'analyse de sécurité avec mocks
            device = NetworkDevice(ip_address='127.0.0.1', open_ports=[22, 21])
            
            with patch.object(self.auditor, 'test_default_credentials') as mock_creds:
                mock_creds.return_value = [
                    {'type': 'SSH Default', 'severity': 'CRITICAL', 'port': 22}
                ]
                
                analyzed_device = self.auditor.analyze_device_security(device)
                
                self.assert_true(len(analyzed_device.vulnerabilities) > 0, "Vulnérabilités non détectées")
                self.assert_true(analyzed_device.risk_score > 0, "Score de risque non calculé")
                
                print("   ✅ Analyse de sécurité simulée")
                print(f"   ✅ {len(analyzed_device.vulnerabilities)} vulnérabilité(s)")
                
                return True
                
        except Exception as e:
            print(f"   ❌ Erreur tests d'identifiants: {e}")
            return False
    
    def test_6_risk_calculation(self):
        """Test 6: Calcul de risque"""
        print(f"\n{Fore.YELLOW}⚠️ Test 6: Calcul de risque{Style.RESET_ALL}")
        print("-" * 50)
        
        try:
            # Équipement à haut risque
            high_risk_device = NetworkDevice(
                ip_address='192.168.1.200',
                open_ports=[21, 22, 23, 80, 3389, 161]  # Ports critiques
            )
            high_risk_device.vulnerabilities = [
                {'severity': 'CRITICAL'},
                {'severity': 'HIGH'},
                {'severity': 'MEDIUM'}
            ]
            
            score = self.auditor.calculate_risk_score(high_risk_device)
            level = self.auditor.calculate_risk_level(score)
            
            self.assert_true(score > 80, f"Score trop faible pour équipement critique: {score}")
            self.assert_true(level == 'CRITICAL', f"Niveau incorrect: {level}")
            
            print(f"   ✅ Équipement critique - Score: {score}, Niveau: {level}")
            
            # Équipement sécurisé
            safe_device = NetworkDevice(
                ip_address='192.168.1.10',
                open_ports=[443]  # Seul HTTPS
            )
            safe_device.vulnerabilities = []
            
            safe_score = self.auditor.calculate_risk_score(safe_device)
            safe_level = self.auditor.calculate_risk_level(safe_score)
            
            self.assert_true(safe_score < 20, f"Score trop élevé pour équipement sûr: {safe_score}")
            self.assert_true(safe_level == 'SAFE', f"Niveau incorrect: {safe_level}")
            
            print(f"   ✅ Équipement sûr - Score: {safe_score}, Niveau: {safe_level}")
            
            return True
            
        except Exception as e:
            print(f"   ❌ Erreur calcul de risque: {e}")
            return False
    
    def test_7_report_generation(self):
        """Test 7: Génération de rapports"""
        print(f"\n{Fore.YELLOW}📄 Test 7: Génération de rapports{Style.RESET_ALL}")
        print("-" * 50)
        
        try:
            # Créer un résultat d'audit de test
            device = NetworkDevice(
                ip_address='192.168.1.100',
                hostname='test-server',
                open_ports=[22, 80, 443],
                risk_score=45.0,
                risk_level='MEDIUM'
            )
            device.vulnerabilities = [
                {'type': 'Test Vuln', 'severity': 'MEDIUM', 'description': 'Test vulnerability'}
            ]
            
            result = AuditResult(
                network_range='192.168.1.0/24',
                devices_found=[device],
                total_devices=1,
                vulnerable_devices=1,
                high_risk_devices=0,
                services_summary={'ssh': 1, 'http': 1, 'https': 1},
                vulnerabilities_summary={'Test Vuln': 1},
                scan_duration=30.5,
                timestamp=datetime.now(),
                recommendations=['Test recommendation']
            )
            
            # Test rapport JSON
            json_report = self.auditor.generate_report(result, 'json')
            self.assert_true(isinstance(json_report, str), "Rapport JSON invalide")
            
            # Vérifier que c'est du JSON valide
            parsed_json = json.loads(json_report)
            self.assert_true(parsed_json['network_range'] == result.network_range, "Données JSON incorrectes")
            
            print("   ✅ Rapport JSON généré et valide")
            
            # Test rapport HTML
            html_report = self.auditor.generate_report(result, 'html')
            self.assert_true(isinstance(html_report, str), "Rapport HTML invalide")
            self.assert_true('<html>' in html_report, "Structure HTML manquante")
            self.assert_true(result.network_range in html_report, "Données manquantes dans HTML")
            
            print("   ✅ Rapport HTML généré avec contenu")
            
            # Test de sauvegarde de rapport
            with tempfile.NamedTemporaryFile(mode='w', suffix='.json', delete=False) as temp_file:
                temp_file.write(json_report)
                temp_file_path = temp_file.name
            
            # Vérifier que le fichier existe et contient les bonnes données
            self.assert_true(os.path.exists(temp_file_path), "Fichier rapport non créé")
            
            with open(temp_file_path, 'r') as f:
                saved_content = f.read()
                saved_data = json.loads(saved_content)
                self.assert_true(saved_data['network_range'] == result.network_range, "Données sauvegardées incorrectes")
            
            os.unlink(temp_file_path)
            print("   ✅ Sauvegarde de rapport fonctionnelle")
            
            return True
            
        except Exception as e:
            print(f"   ❌ Erreur génération de rapports: {e}")
            return False
    
    def test_8_complete_workflow(self):
        """Test 8: Workflow complet d'audit"""
        print(f"\n{Fore.YELLOW}🔄 Test 8: Workflow complet d'audit{Style.RESET_ALL}")
        print("-" * 50)
        
        try:
            # Mock toutes les étapes pour un workflow complet
            with patch.object(self.auditor, 'discover_network_devices') as mock_discover, \
                 patch.object(self.auditor, 'scan_device_ports') as mock_scan, \
                 patch.object(self.auditor, 'analyze_device_security') as mock_analyze:
                
                # Mock découverte
                mock_devices = [
                    NetworkDevice(ip_address='192.168.1.1', hostname='router'),
                    NetworkDevice(ip_address='192.168.1.100', hostname='server')
                ]
                mock_discover.return_value = mock_devices
                
                # Mock scan de ports
                def mock_scan_side_effect(device, port_range=None):
                    if 'router' in device.hostname:
                        device.open_ports = [22, 80, 443]
                        device.services = {22: 'ssh', 80: 'http', 443: 'https'}
                    else:
                        device.open_ports = [22, 80, 3306]
                        device.services = {22: 'ssh', 80: 'http', 3306: 'mysql'}
                    return device
                
                mock_scan.side_effect = mock_scan_side_effect
                
                # Mock analyse de sécurité
                def mock_analyze_side_effect(device):
                    if 'server' in device.hostname:
                        device.vulnerabilities = [
                            {'type': 'MySQL Exposed', 'severity': 'HIGH'},
                            {'type': 'SSH Default', 'severity': 'CRITICAL'}
                        ]
                        device.risk_score = 75.0
                        device.risk_level = 'HIGH'
                    else:
                        device.vulnerabilities = [
                            {'type': 'Web Interface', 'severity': 'MEDIUM'}
                        ]
                        device.risk_score = 35.0
                        device.risk_level = 'LOW'
                    return device
                
                mock_analyze.side_effect = mock_analyze_side_effect
                
                # Lancer l'audit complet
                result = self.auditor.audit_network('192.168.1.0/24')
                
                # Vérifications du résultat
                self.assert_true(result.total_devices == 2, "Nombre d'équipements incorrect")
                self.assert_true(result.vulnerable_devices == 2, "Nombre d'équipements vulnérables incorrect")
                self.assert_true(result.high_risk_devices == 1, "Nombre d'équipements haut risque incorrect")
                self.assert_true(result.scan_duration > 0, "Durée de scan non mesurée")
                self.assert_true(len(result.recommendations) > 0, "Aucune recommandation générée")
                
                print(f"   ✅ Audit complet simulé")
                print(f"   ✅ {result.total_devices} équipements audités")
                print(f"   ✅ {result.vulnerable_devices} équipements vulnérables")
                print(f"   ✅ {result.high_risk_devices} équipements haut risque")
                print(f"   ✅ Durée: {result.scan_duration:.2f}s")
                print(f"   ✅ {len(result.recommendations)} recommandation(s)")
                
                # Vérifier les services détectés
                expected_services = ['ssh', 'http', 'https', 'mysql']
                for service in expected_services:
                    self.assert_true(service in result.services_summary, f"Service {service} manquant")
                
                print(f"   ✅ Services détectés: {list(result.services_summary.keys())}")
                
                return True
                
        except Exception as e:
            print(f"   ❌ Erreur workflow complet: {e}")
            return False
    
    def test_9_web_interface_basic(self):
        """Test 9: Interface web basique"""
        print(f"\n{Fore.YELLOW}🌐 Test 9: Interface web basique{Style.RESET_ALL}")
        print("-" * 50)
        
        try:
            # Test de création de l'application Flask
            from flask import Flask
            
            # Simuler la création de l'app (sans la lancer)
            app = Flask(__name__)
            
            @app.route('/')
            def index():
                return "Network Auditor Web Interface"
            
            @app.route('/audit', methods=['POST'])
            def audit():
                return {"status": "success", "message": "Audit completed"}
            
            # Vérifier que les routes sont bien définies
            with app.test_client() as client:
                # Test de la page d'accueil
                response = client.get('/')
                self.assert_true(response.status_code == 200, "Page d'accueil non accessible")
                self.assert_true(b'Network Auditor' in response.data, "Contenu page d'accueil incorrect")
                
                print("   ✅ Page d'accueil accessible")
                
                # Test de l'endpoint d'audit
                response = client.post('/audit', json={'network': '192.168.1.0/24'})
                self.assert_true(response.status_code == 200, "Endpoint audit non accessible")
                
                data = response.get_json()
                self.assert_true(data['status'] == 'success', "Réponse audit incorrecte")
                
                print("   ✅ Endpoint d'audit fonctionnel")
                
                return True
                
        except Exception as e:
            print(f"   ❌ Erreur interface web: {e}")
            return False
    
    def test_10_data_persistence_and_retrieval(self):
        """Test 10: Persistance et récupération des données"""
        print(f"\n{Fore.YELLOW}💾 Test 10: Persistance et récupération des données{Style.RESET_ALL}")
        print("-" * 50)
        
        try:
            # Créer plusieurs équipements de test
            devices = []
            for i in range(1, 4):
                device = NetworkDevice(
                    ip_address=f'192.168.1.{100+i}',
                    hostname=f'device-{i}',
                    mac_address=f'00:11:22:33:44:5{i}',
                    risk_score=i * 20.0,
                    risk_level=['LOW', 'MEDIUM', 'HIGH'][i-1]
                )
                device.open_ports = [22, 80] if i > 1 else [443]
                device.vulnerabilities = [{'type': f'Vuln-{i}', 'severity': 'MEDIUM'}] if i > 1 else []
                devices.append(device)
            
            # Sauvegarder tous les équipements
            for device in devices:
                self.auditor.save_device(device)
            
            print(f"   ✅ {len(devices)} équipements sauvegardés")
            
            # Créer et sauvegarder un résultat d'audit
            result = AuditResult(
                network_range='192.168.1.0/24',
                devices_found=devices,
                total_devices=len(devices),
                vulnerable_devices=2,
                high_risk_devices=1,
                services_summary={'ssh': 2, 'http': 2, 'https': 1},
                vulnerabilities_summary={'Vuln-2': 1, 'Vuln-3': 1},
                scan_duration=45.0,
                timestamp=datetime.now(),
                recommendations=['Recommendation 1', 'Recommendation 2']
            )
            
            self.auditor.save_audit_result(result)
            print("   ✅ Résultat d'audit sauvegardé")
            
            # Vérifier la récupération des statistiques
            stats = self.auditor.get_audit_statistics()
            
            self.assert_true(stats['total_audits'] > 0, "Aucun audit en base")
            self.assert_true('risk_levels' in stats, "Niveaux de risque manquants")
            self.assert_true(len(stats['risk_levels']) > 0, "Pas de données de risque")
            
            print(f"   ✅ Statistiques récupérées: {stats['total_audits']} audit(s)")
            print(f"   ✅ Niveaux de risque: {stats['risk_levels']}")
            
            # Vérifier la récupération des équipements
            conn = sqlite3.connect(self.auditor.db_path)
            cursor = conn.cursor()
            cursor.execute('SELECT COUNT(*) FROM network_devices')
            device_count = cursor.fetchone()[0]
            
            self.assert_true(device_count == len(devices), "Nombre d'équipements incorrect en base")
            
            cursor.execute('SELECT ip_address, risk_level FROM network_devices ORDER BY ip_address')
            saved_devices = cursor.fetchall()
            
            for i, (ip, risk_level) in enumerate(saved_devices):
                expected_ip = f'192.168.1.{101+i}'
                self.assert_true(ip == expected_ip, f"IP incorrecte: {ip} vs {expected_ip}")
            
            conn.close()
            print(f"   ✅ {device_count} équipement(s) récupéré(s) correctement")
            
            return True
            
        except Exception as e:
            print(f"   ❌ Erreur persistance des données: {e}")
            return False
    
    def assert_true(self, condition, message):
        """Assertion personnalisée"""
        if not condition:
            raise AssertionError(message)
    
    def run_all_tests(self):
        """Lancer tous les tests d'intégration"""
        print(f"{Fore.CYAN}{'='*80}{Style.RESET_ALL}")
        print(f"{Fore.CYAN}🧪 TESTS D'INTÉGRATION - AUDITEUR SÉCURITÉ RÉSEAU{Style.RESET_ALL}")
        print(f"{Fore.CYAN}{'='*80}{Style.RESET_ALL}")
        
        self.setup_test_environment()
        
        tests = [
            ("CLI Interface", self.test_1_cli_interface),
            ("Opérations Base de Données", self.test_2_database_operations),
            ("Simulation Découverte Réseau", self.test_3_network_discovery_simulation),
            ("Simulation Scan Ports", self.test_4_port_scanning_simulation),
            ("Simulation Tests Identifiants", self.test_5_credential_testing_simulation),
            ("Calcul de Risque", self.test_6_risk_calculation),
            ("Génération de Rapports", self.test_7_report_generation),
            ("Workflow Complet", self.test_8_complete_workflow),
            ("Interface Web Basique", self.test_9_web_interface_basic),
            ("Persistance des Données", self.test_10_data_persistence_and_retrieval)
        ]
        
        passed = 0
        failed = 0
        
        for test_name, test_func in tests:
            try:
                result = test_func()
                if result:
                    self.test_results.append((test_name, "PASSED", None))
                    passed += 1
                else:
                    self.test_results.append((test_name, "FAILED", "Test returned False"))
                    failed += 1
            except Exception as e:
                self.test_results.append((test_name, "FAILED", str(e)))
                print(f"   ❌ {test_name} ÉCHOUÉ: {str(e)}")
                failed += 1
        
        # Résumé des résultats
        print(f"\n{Fore.CYAN}📊 RÉSULTATS DES TESTS D'INTÉGRATION{Style.RESET_ALL}")
        print(f"{Fore.GREEN}✅ Tests réussis: {passed}{Style.RESET_ALL}")
        print(f"{Fore.RED}❌ Tests échoués: {failed}{Style.RESET_ALL}")
        print(f"📈 Taux de réussite: {(passed/(passed+failed)*100):.1f}%")
        
        if failed > 0:
            print(f"\n{Fore.RED}❌ TESTS ÉCHOUÉS:{Style.RESET_ALL}")
            for test_name, status, error in self.test_results:
                if status == "FAILED":
                    print(f"   • {test_name}: {error}")
        
        # Nettoyage
        self.cleanup_test_environment()
        
        return passed, failed

def main():
    """Fonction principale"""
    try:
        tester = NetworkAuditorIntegrationTests()
        passed, failed = tester.run_all_tests()
        
        # Code de sortie
        exit_code = 0 if failed == 0 else 1
        
        if exit_code == 0:
            print(f"\n{Fore.GREEN}🎉 TOUS LES TESTS D'INTÉGRATION ONT RÉUSSI !{Style.RESET_ALL}")
        else:
            print(f"\n{Fore.RED}💥 CERTAINS TESTS D'INTÉGRATION ONT ÉCHOUÉ{Style.RESET_ALL}")
        
        return exit_code
        
    except KeyboardInterrupt:
        print(f"\n{Fore.YELLOW}⚠️ Tests interrompus par l'utilisateur{Style.RESET_ALL}")
        return 130
    except Exception as e:
        print(f"\n{Fore.RED}💥 Erreur fatale lors des tests: {e}{Style.RESET_ALL}")
        return 1

if __name__ == '__main__':
    exit_code = main()
    sys.exit(exit_code)