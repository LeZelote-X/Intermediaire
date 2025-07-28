#!/usr/bin/env python3
"""
🌐 Exemples d'utilisation - Auditeur de Sécurité Réseau - Projet 12
Exemples pratiques et cas d'usage avancés
"""

import sys
import json
import time
from datetime import datetime

# Ajouter le répertoire du projet au path
sys.path.insert(0, '/app/12-auditeur-securite-reseau')

from network_auditor import NetworkAuditor, NetworkDevice, print_audit_result
from colorama import init, Fore, Style

# Initialisation colorama
init(autoreset=True)

def example_1_basic_network_scan():
    """Exemple 1: Scan basique d'un réseau local"""
    print(f"\n{Fore.CYAN}{'='*80}{Style.RESET_ALL}")
    print(f"{Fore.CYAN}📡 EXEMPLE 1: Scan Basique du Réseau Local{Style.RESET_ALL}")
    print(f"{Fore.CYAN}{'='*80}{Style.RESET_ALL}")
    
    print("Cet exemple montre comment scanner un réseau local simple.")
    print("Usage typique: audit de votre réseau domestique ou de bureau")
    
    # Initialiser l'auditeur
    auditor = NetworkAuditor("example_audit.db")
    
    # Exemple avec un réseau simulé (remplacez par votre réseau réel)
    print(f"\n{Fore.YELLOW}⚠️  Note: Remplacez '192.168.1.0/24' par votre réseau réel{Style.RESET_ALL}")
    print("Commande équivalente en CLI:")
    print("python network_auditor.py --network 192.168.1.0/24 --detailed")
    
    try:
        # Simulation d'un scan (commenté pour éviter le scan réel)
        # result = auditor.audit_network('192.168.1.0/24')
        # print_audit_result(result, detailed=True)
        
        print("\n✅ Pour exécuter ce scan:")
        print("1. Modifiez l'adresse réseau selon votre environnement")
        print("2. Décommentez les lignes de scan")
        print("3. Exécutez le script")
        
    except Exception as e:
        print(f"❌ Erreur lors du scan: {e}")

def example_2_targeted_port_scan():
    """Exemple 2: Scan ciblé de ports spécifiques"""
    print(f"\n{Fore.CYAN}{'='*80}{Style.RESET_ALL}")
    print(f"{Fore.CYAN}🎯 EXEMPLE 2: Scan Ciblé de Ports Spécifiques{Style.RESET_ALL}")
    print(f"{Fore.CYAN}{'='*80}{Style.RESET_ALL}")
    
    print("Cet exemple montre comment scanner uniquement des ports critiques.")
    print("Usage: audit rapide des services essentiels")
    
    auditor = NetworkAuditor("example_audit.db")
    
    # Ports critiques à auditer
    critical_ports = "22,21,23,80,443,3389,161,445,1433,3306"
    
    print(f"\nPorts ciblés: {critical_ports}")
    print("- 22: SSH")
    print("- 21: FTP")
    print("- 23: Telnet")
    print("- 80/443: HTTP/HTTPS")
    print("- 3389: RDP")
    print("- 161: SNMP")
    print("- 445: SMB")
    print("- 1433: SQL Server")
    print("- 3306: MySQL")
    
    print("\nCommande équivalente en CLI:")
    print(f"python network_auditor.py --network 192.168.1.0/24 --ports {critical_ports}")
    
    try:
        # Simulation
        # result = auditor.audit_network('192.168.1.0/24', critical_ports)
        print("\n✅ Ce scan sera plus rapide car il ne teste que les ports critiques")
        
    except Exception as e:
        print(f"❌ Erreur: {e}")

def example_3_single_device_audit():
    """Exemple 3: Audit approfondi d'un équipement spécifique"""
    print(f"\n{Fore.CYAN}{'='*80}{Style.RESET_ALL}")
    print(f"{Fore.CYAN}🔍 EXEMPLE 3: Audit Approfondi d'un Équipement{Style.RESET_ALL}")
    print(f"{Fore.CYAN}{'='*80}{Style.RESET_ALL}")
    
    print("Cet exemple montre l'audit détaillé d'un seul équipement.")
    print("Usage: investigation approfondie d'un serveur suspect")
    
    auditor = NetworkAuditor("example_audit.db")
    
    target_ip = "192.168.1.100"  # IP à auditer
    
    print(f"\n🎯 Cible: {target_ip}")
    print("Étapes de l'audit approfondi:")
    print("1. Découverte de l'équipement")
    print("2. Scan complet des ports (1-65535)")
    print("3. Identification des services")
    print("4. Test des mots de passe par défaut")
    print("5. Évaluation des vulnérabilités")
    
    print(f"\nCommande équivalente en CLI:")
    print(f"python network_auditor.py --network {target_ip}/32 --ports 1-65535 --detailed")
    
    # Exemple de création manuelle d'un équipement pour démonstration
    device = NetworkDevice(
        ip_address=target_ip,
        hostname="example-server",
        mac_address="00:50:56:C0:00:01",
        vendor="VMware",
        os_detection="Linux Ubuntu 20.04",
        open_ports=[22, 80, 443, 3306],
        risk_score=45.0,
        risk_level="MEDIUM"
    )
    
    device.services = {
        22: "ssh OpenSSH 8.2",
        80: "http Apache 2.4.41",
        443: "https Apache 2.4.41",
        3306: "mysql MySQL 8.0.25"
    }
    
    device.vulnerabilities = [
        {
            'type': 'Missing Security Headers',
            'severity': 'MEDIUM',
            'description': 'Serveur web sans en-têtes de sécurité',
            'port': 80
        },
        {
            'type': 'MySQL Default Configuration',
            'severity': 'LOW',
            'description': 'Configuration MySQL par défaut détectée',
            'port': 3306
        }
    ]
    
    print(f"\n📋 Exemple de résultat pour {device.ip_address}:")
    print(f"  Hostname: {device.hostname}")
    print(f"  OS: {device.os_detection}")
    print(f"  Ports ouverts: {', '.join(map(str, device.open_ports))}")
    print(f"  Score de risque: {device.risk_score}/100 ({device.risk_level})")
    print(f"  Vulnérabilités: {len(device.vulnerabilities)}")

def example_4_compliance_audit():
    """Exemple 4: Audit de conformité sécurité"""
    print(f"\n{Fore.CYAN}{'='*80}{Style.RESET_ALL}")
    print(f"{Fore.CYAN}📋 EXEMPLE 4: Audit de Conformité Sécurité{Style.RESET_ALL}")
    print(f"{Fore.CYAN}{'='*80}{Style.RESET_ALL}")
    
    print("Cet exemple montre un audit orienté conformité sécurité.")
    print("Usage: validation des politiques de sécurité d'entreprise")
    
    # Définir les critères de conformité
    compliance_rules = {
        'forbidden_services': [21, 23, 135, 139],  # FTP, Telnet, RPC, NetBIOS
        'required_encryption': [443, 993, 995],     # HTTPS, IMAPS, POP3S
        'max_risk_score': 30.0,                     # Score maximum acceptable
        'forbidden_credentials': ['admin:admin', 'root:root'],
        'required_security_headers': [
            'X-Frame-Options',
            'X-Content-Type-Options',
            'Strict-Transport-Security'
        ]
    }
    
    print("\n📏 Critères de conformité:")
    print(f"• Services interdits: {compliance_rules['forbidden_services']}")
    print(f"• Chiffrement requis: {compliance_rules['required_encryption']}")
    print(f"• Score de risque max: {compliance_rules['max_risk_score']}")
    print(f"• Identifiants interdits: {', '.join(compliance_rules['forbidden_credentials'])}")
    
    def check_compliance(audit_result):
        """Vérifier la conformité d'un résultat d'audit"""
        compliance_issues = []
        
        for device in audit_result.devices_found:
            # Vérifier les services interdits
            forbidden_found = [p for p in device.open_ports if p in compliance_rules['forbidden_services']]
            if forbidden_found:
                compliance_issues.append(f"❌ {device.ip_address}: Services interdits {forbidden_found}")
            
            # Vérifier le score de risque
            if device.risk_score > compliance_rules['max_risk_score']:
                compliance_issues.append(f"⚠️ {device.ip_address}: Score trop élevé ({device.risk_score})")
            
            # Vérifier les identifiants par défaut
            for vuln in device.vulnerabilities:
                if 'Default' in vuln.get('type', '') and 'Credentials' in vuln.get('type', ''):
                    compliance_issues.append(f"🔑 {device.ip_address}: Identifiants par défaut détectés")
        
        return compliance_issues
    
    print("\n✅ Fonction de vérification de conformité créée")
    print("Cette fonction peut être intégrée dans vos processus d'audit automatisés")

def example_5_continuous_monitoring():
    """Exemple 5: Monitoring continu de sécurité"""
    print(f"\n{Fore.CYAN}{'='*80}{Style.RESET_ALL}")
    print(f"{Fore.CYAN}📊 EXEMPLE 5: Monitoring Continu de Sécurité{Style.RESET_ALL}")
    print(f"{Fore.CYAN}{'='*80}{Style.RESET_ALL}")
    
    print("Cet exemple montre la mise en place d'un monitoring continu.")
    print("Usage: surveillance automatisée des changements de sécurité")
    
    import schedule
    import threading
    
    class SecurityMonitor:
        def __init__(self, networks_to_monitor):
            self.auditor = NetworkAuditor("monitoring.db")
            self.networks = networks_to_monitor
            self.last_results = {}
            
        def run_scheduled_audit(self, network):
            """Lancer un audit programmé"""
            print(f"🔍 Audit programmé de {network} - {datetime.now()}")
            
            try:
                result = self.auditor.audit_network(network)
                
                # Comparer avec le dernier résultat
                if network in self.last_results:
                    self.compare_results(network, self.last_results[network], result)
                
                self.last_results[network] = result
                
                # Alertes si équipements à haut risque
                if result.high_risk_devices > 0:
                    self.send_alert(f"⚠️ {result.high_risk_devices} équipements à haut risque sur {network}")
                
            except Exception as e:
                print(f"❌ Erreur lors de l'audit de {network}: {e}")
        
        def compare_results(self, network, old_result, new_result):
            """Comparer les résultats d'audit"""
            # Nouveaux équipements
            old_ips = {d.ip_address for d in old_result.devices_found}
            new_ips = {d.ip_address for d in new_result.devices_found}
            
            new_devices = new_ips - old_ips
            removed_devices = old_ips - new_ips
            
            if new_devices:
                print(f"🆕 Nouveaux équipements détectés sur {network}: {new_devices}")
            
            if removed_devices:
                print(f"📴 Équipements disparus de {network}: {removed_devices}")
            
            # Changements de niveau de risque
            for old_device in old_result.devices_found:
                new_device = next((d for d in new_result.devices_found if d.ip_address == old_device.ip_address), None)
                if new_device and new_device.risk_level != old_device.risk_level:
                    print(f"📈 {new_device.ip_address}: Risque {old_device.risk_level} → {new_device.risk_level}")
        
        def send_alert(self, message):
            """Envoyer une alerte (simulation)"""
            print(f"🚨 ALERTE SÉCURITÉ: {message}")
            # Ici vous pourriez intégrer:
            # - Envoi d'email
            # - Webhook Slack/Teams
            # - API de monitoring (Nagios, Zabbix)
            # - SIEM (Splunk, ELK)
        
        def start_monitoring(self):
            """Démarrer le monitoring"""
            print("🚀 Démarrage du monitoring continu...")
            
            for network in self.networks:
                # Programmer un audit quotidien à 2h du matin
                schedule.every().day.at("02:00").do(self.run_scheduled_audit, network)
                
                # Programmer un audit rapide toutes les 4 heures
                schedule.every(4).hours.do(self.run_scheduled_audit, network)
            
            # Lancer le scheduler dans un thread séparé
            def run_scheduler():
                while True:
                    schedule.run_pending()
                    time.sleep(60)
            
            scheduler_thread = threading.Thread(target=run_scheduler, daemon=True)
            scheduler_thread.start()
            
            print("✅ Monitoring configuré avec succès")
    
    # Exemple d'utilisation
    networks_to_monitor = ['192.168.1.0/24', '10.0.0.0/24']
    
    print(f"\n📡 Réseaux à surveiller: {networks_to_monitor}")
    print("📅 Planification:")
    print("  • Audit complet: tous les jours à 2h00")
    print("  • Audit rapide: toutes les 4 heures")
    print("🚨 Alertes configurées pour les équipements à haut risque")
    
    # monitor = SecurityMonitor(networks_to_monitor)
    # monitor.start_monitoring()

def example_6_integration_with_siem():
    """Exemple 6: Intégration avec un SIEM"""
    print(f"\n{Fore.CYAN}{'='*80}{Style.RESET_ALL}")
    print(f"{Fore.CYAN}🔗 EXEMPLE 6: Intégration avec SIEM{Style.RESET_ALL}")
    print(f"{Fore.CYAN}{'='*80}{Style.RESET_ALL}")
    
    print("Cet exemple montre l'intégration avec des solutions SIEM.")
    print("Usage: envoi automatique des résultats vers Splunk, ELK, etc.")
    
    import json
    import requests
    from datetime import datetime
    
    class SIEMIntegration:
        def __init__(self, siem_config):
            self.config = siem_config
            self.auditor = NetworkAuditor("siem_audit.db")
        
        def format_for_splunk(self, audit_result):
            """Formater les résultats pour Splunk"""
            events = []
            
            # Événement principal d'audit
            main_event = {
                "timestamp": audit_result.timestamp.isoformat(),
                "event_type": "network_audit",
                "network_range": audit_result.network_range,
                "total_devices": audit_result.total_devices,
                "vulnerable_devices": audit_result.vulnerable_devices,
                "high_risk_devices": audit_result.high_risk_devices,
                "scan_duration": audit_result.scan_duration
            }
            events.append(main_event)
            
            # Événements par équipement
            for device in audit_result.devices_found:
                device_event = {
                    "timestamp": audit_result.timestamp.isoformat(),
                    "event_type": "device_audit",
                    "ip_address": device.ip_address,
                    "hostname": device.hostname,
                    "risk_score": device.risk_score,
                    "risk_level": device.risk_level,
                    "open_ports": device.open_ports,
                    "vulnerability_count": len(device.vulnerabilities)
                }
                events.append(device_event)
                
                # Événements par vulnérabilité
                for vuln in device.vulnerabilities:
                    vuln_event = {
                        "timestamp": audit_result.timestamp.isoformat(),
                        "event_type": "vulnerability",
                        "ip_address": device.ip_address,
                        "vulnerability_type": vuln.get('type'),
                        "severity": vuln.get('severity'),
                        "description": vuln.get('description'),
                        "port": vuln.get('port')
                    }
                    events.append(vuln_event)
            
            return events
        
        def send_to_splunk(self, events):
            """Envoyer les événements à Splunk"""
            splunk_url = self.config.get('splunk_url')
            splunk_token = self.config.get('splunk_token')
            
            headers = {
                'Authorization': f'Splunk {splunk_token}',
                'Content-Type': 'application/json'
            }
            
            for event in events:
                payload = {
                    "event": event,
                    "sourcetype": "network_audit",
                    "source": "network_auditor",
                    "index": self.config.get('splunk_index', 'security')
                }
                
                try:
                    # response = requests.post(splunk_url, headers=headers, json=payload)
                    print(f"📤 Événement envoyé à Splunk: {event.get('event_type')}")
                except Exception as e:
                    print(f"❌ Erreur Splunk: {e}")
        
        def format_for_elasticsearch(self, audit_result):
            """Formater les résultats pour Elasticsearch"""
            documents = []
            
            for device in audit_result.devices_found:
                doc = {
                    "@timestamp": audit_result.timestamp.isoformat(),
                    "audit": {
                        "network_range": audit_result.network_range,
                        "scan_duration": audit_result.scan_duration
                    },
                    "device": {
                        "ip_address": device.ip_address,
                        "hostname": device.hostname,
                        "mac_address": device.mac_address,
                        "vendor": device.vendor,
                        "os_detection": device.os_detection,
                        "risk_score": device.risk_score,
                        "risk_level": device.risk_level
                    },
                    "ports": device.open_ports,
                    "services": device.services,
                    "vulnerabilities": device.vulnerabilities
                }
                documents.append(doc)
            
            return documents
        
        def send_to_elasticsearch(self, documents):
            """Envoyer les documents à Elasticsearch"""
            es_url = self.config.get('elasticsearch_url')
            es_index = self.config.get('elasticsearch_index', 'network-audit')
            
            for doc in documents:
                try:
                    # response = requests.post(f"{es_url}/{es_index}/_doc", json=doc)
                    print(f"📤 Document envoyé à Elasticsearch: {doc['device']['ip_address']}")
                except Exception as e:
                    print(f"❌ Erreur Elasticsearch: {e}")
    
    # Configuration d'exemple
    siem_config = {
        'splunk_url': 'https://splunk.company.com:8088/services/collector',
        'splunk_token': 'your-splunk-hec-token',
        'splunk_index': 'security',
        'elasticsearch_url': 'https://elasticsearch.company.com:9200',
        'elasticsearch_index': 'network-audit'
    }
    
    print("\n🔧 Configuration SIEM:")
    print("• Splunk HEC (HTTP Event Collector)")
    print("• Elasticsearch avec index dédié")
    print("• Format JSON standardisé")
    print("• Événements horodatés avec métadonnées")
    
    # siem = SIEMIntegration(siem_config)
    print("\n✅ Intégration SIEM configurée")

def example_7_custom_vulnerability_rules():
    """Exemple 7: Règles de vulnérabilités personnalisées"""
    print(f"\n{Fore.CYAN}{'='*80}{Style.RESET_ALL}")
    print(f"{Fore.CYAN}⚙️ EXEMPLE 7: Règles de Vulnérabilités Personnalisées{Style.RESET_ALL}")
    print(f"{Fore.CYAN}{'='*80}{Style.RESET_ALL}")
    
    print("Cet exemple montre comment ajouter des règles de vulnérabilités personnalisées.")
    print("Usage: adaptation aux spécificités de votre environnement")
    
    class CustomVulnerabilityEngine:
        def __init__(self, auditor):
            self.auditor = auditor
            self.custom_rules = []
        
        def add_custom_rule(self, rule):
            """Ajouter une règle personnalisée"""
            self.custom_rules.append(rule)
        
        def check_custom_vulnerabilities(self, device):
            """Vérifier les vulnérabilités personnalisées"""
            custom_vulns = []
            
            for rule in self.custom_rules:
                if rule['check_function'](device):
                    vuln = {
                        'type': rule['name'],
                        'severity': rule['severity'],
                        'description': rule['description'],
                        'remediation': rule['remediation']
                    }
                    custom_vulns.append(vuln)
            
            return custom_vulns
    
    # Exemples de règles personnalisées
    def check_database_exposed(device):
        """Vérifier si une base de données est exposée directement"""
        db_ports = [3306, 5432, 1433, 1521, 27017]  # MySQL, PostgreSQL, SQL Server, Oracle, MongoDB
        return any(port in device.open_ports for port in db_ports)
    
    def check_development_ports(device):
        """Vérifier la présence de ports de développement"""
        dev_ports = [3000, 8080, 8000, 9000, 4200, 8888]  # Ports de dev courants
        return any(port in device.open_ports for port in dev_ports)
    
    def check_legacy_protocols(device):
        """Vérifier les protocoles legacy"""
        legacy_ports = [23, 513, 514, 79, 135]  # Telnet, rlogin, rsh, finger, RPC
        return any(port in device.open_ports for port in legacy_ports)
    
    def check_weak_encryption(device):
        """Vérifier les protocoles à chiffrement faible"""
        # Rechercher des services HTTP sur des ports non-standard
        http_ports = [8080, 8000, 9000]
        return any(port in device.open_ports and port in http_ports for port in device.open_ports)
    
    # Définir les règles personnalisées
    custom_rules = [
        {
            'name': 'Database Directly Exposed',
            'check_function': check_database_exposed,
            'severity': 'HIGH',
            'description': 'Base de données accessible directement depuis l\'extérieur',
            'remediation': 'Placer la base de données derrière un firewall et utiliser un reverse proxy'
        },
        {
            'name': 'Development Ports Open',
            'check_function': check_development_ports,
            'severity': 'MEDIUM',
            'description': 'Ports de développement ouverts en production',
            'remediation': 'Fermer les ports de développement ou les restreindre aux réseaux internes'
        },
        {
            'name': 'Legacy Protocols Active',
            'check_function': check_legacy_protocols,
            'severity': 'HIGH',
            'description': 'Protocoles legacy non sécurisés actifs',
            'remediation': 'Désactiver les protocoles legacy et migrer vers des alternatives sécurisées'
        },
        {
            'name': 'Weak Encryption Detected',
            'check_function': check_weak_encryption,
            'severity': 'MEDIUM',
            'description': 'Services utilisant un chiffrement faible ou absent',
            'remediation': 'Migrer vers HTTPS/TLS et utiliser des chiffrements forts'
        }
    ]
    
    print("\n📋 Règles personnalisées définies:")
    for i, rule in enumerate(custom_rules, 1):
        print(f"{i}. {rule['name']} - Sévérité: {rule['severity']}")
        print(f"   Description: {rule['description']}")
        print(f"   Remédiation: {rule['remediation']}")
    
    # Exemple d'utilisation
    auditor = NetworkAuditor("custom_rules.db")
    vuln_engine = CustomVulnerabilityEngine(auditor)
    
    # Ajouter les règles
    for rule in custom_rules:
        vuln_engine.add_custom_rule(rule)
    
    print(f"\n✅ {len(custom_rules)} règles personnalisées ajoutées au moteur")

def main():
    """Fonction principale des exemples"""
    print(f"{Fore.CYAN}{'='*80}{Style.RESET_ALL}")
    print(f"{Fore.CYAN}📚 EXEMPLES D'UTILISATION - AUDITEUR SÉCURITÉ RÉSEAU{Style.RESET_ALL}")
    print(f"{Fore.CYAN}{'='*80}{Style.RESET_ALL}")
    
    examples = [
        ("1", "Scan Basique du Réseau Local", example_1_basic_network_scan),
        ("2", "Scan Ciblé de Ports Spécifiques", example_2_targeted_port_scan),
        ("3", "Audit Approfondi d'un Équipement", example_3_single_device_audit),
        ("4", "Audit de Conformité Sécurité", example_4_compliance_audit),
        ("5", "Monitoring Continu de Sécurité", example_5_continuous_monitoring),
        ("6", "Intégration avec SIEM", example_6_integration_with_siem),
        ("7", "Règles de Vulnérabilités Personnalisées", example_7_custom_vulnerability_rules)
    ]
    
    while True:
        print(f"\n{Fore.GREEN}📋 EXEMPLES DISPONIBLES:{Style.RESET_ALL}")
        for num, title, _ in examples:
            print(f"  {num}. {title}")
        print("  0. Quitter")
        
        choice = input(f"\n{Fore.YELLOW}Choisissez un exemple (0-7): {Style.RESET_ALL}")
        
        if choice == "0":
            print("👋 Au revoir !")
            break
        
        example_func = next((func for num, _, func in examples if num == choice), None)
        if example_func:
            example_func()
            input(f"\n{Fore.CYAN}Appuyez sur Entrée pour continuer...{Style.RESET_ALL}")
        else:
            print("❌ Choix invalide !")

if __name__ == '__main__':
    try:
        main()
    except KeyboardInterrupt:
        print(f"\n\n{Fore.YELLOW}👋 Arrêt demandé par l'utilisateur{Style.RESET_ALL}")
    except Exception as e:
        print(f"\n❌ Erreur: {e}")