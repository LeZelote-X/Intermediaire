#!/usr/bin/env python3
"""
Tests backend complets pour le Projet 13 - Simulateur d'Attaques SQL
Tests exhaustifs de toutes les fonctionnalités backend
"""

import os
import sys
import json
import sqlite3
import tempfile
import time
import subprocess
import threading
from datetime import datetime
from unittest.mock import patch, Mock

# Ajouter le répertoire du projet au path
sys.path.insert(0, '/app/13-simulateur-attaques-sql')

from sql_injection_simulator import (
    SQLInjectionSimulator, SQLInjectionTest, VulnerableQuery, TestResult,
    SimulationReport
)

class SQLInjectionBackendTests:
    """Tests backend complets pour le simulateur d'injection SQL"""
    
    def __init__(self):
        self.temp_db = None
        self.simulator = None
        self.test_results = []
        self.issues_found = []
        
    def setup_test_environment(self):
        """Configurer l'environnement de test"""
        print("🔧 Configuration de l'environnement de test")
        
        # Créer une base temporaire
        self.temp_db = tempfile.NamedTemporaryFile(suffix='.db', delete=False)
        self.temp_db.close()
        
        # Initialiser le simulateur
        self.simulator = SQLInjectionSimulator(self.temp_db.name)
        
        print(f"   ✅ Base de données temporaire: {self.temp_db.name}")
        print(f"   ✅ Simulateur initialisé")
        
    def cleanup_test_environment(self):
        """Nettoyer l'environnement de test"""
        if self.temp_db and os.path.exists(self.temp_db.name):
            os.unlink(self.temp_db.name)
    
    def log_issue(self, severity, component, description, error=None):
        """Enregistrer un problème trouvé"""
        issue = {
            'severity': severity,  # CRITICAL, HIGH, MEDIUM, LOW
            'component': component,
            'description': description,
            'error': str(error) if error else None,
            'timestamp': datetime.now().isoformat()
        }
        self.issues_found.append(issue)
        
        severity_colors = {
            'CRITICAL': '🔴',
            'HIGH': '🟠', 
            'MEDIUM': '🟡',
            'LOW': '🔵'
        }
        
        print(f"   {severity_colors.get(severity, '⚪')} {severity}: {description}")
        if error:
            print(f"      Erreur: {error}")
    
    def test_1_database_initialization(self):
        """Test 1: Initialisation et structure de la base de données"""
        print("\n🗄️ Test 1: Initialisation et structure de la base de données")
        print("-" * 60)
        
        try:
            conn = sqlite3.connect(self.simulator.db_path)
            cursor = conn.cursor()
            
            # Vérifier les tables requises
            cursor.execute("SELECT name FROM sqlite_master WHERE type='table'")
            tables = [row[0] for row in cursor.fetchall()]
            
            required_tables = ['users', 'products', 'orders', 'test_logs']
            for table in required_tables:
                if table not in tables:
                    self.log_issue('CRITICAL', 'Database', f'Table {table} manquante')
                    return False
            
            print(f"   ✅ {len(required_tables)} tables créées correctement")
            
            # Vérifier les données de test
            cursor.execute('SELECT COUNT(*) FROM users')
            user_count = cursor.fetchone()[0]
            if user_count < 5:
                self.log_issue('MEDIUM', 'Database', f'Seulement {user_count} utilisateurs de test (minimum 5 recommandé)')
            else:
                print(f"   ✅ {user_count} utilisateurs de test")
            
            cursor.execute('SELECT COUNT(*) FROM products')
            product_count = cursor.fetchone()[0]
            if product_count < 3:
                self.log_issue('MEDIUM', 'Database', f'Seulement {product_count} produits de test (minimum 3 recommandé)')
            else:
                print(f"   ✅ {product_count} produits de test")
            
            # Vérifier la structure des tables
            cursor.execute("PRAGMA table_info(users)")
            user_columns = [row[1] for row in cursor.fetchall()]
            expected_user_columns = ['id', 'username', 'password', 'email', 'role', 'active', 'created_at']
            
            for col in expected_user_columns:
                if col not in user_columns:
                    self.log_issue('HIGH', 'Database', f'Colonne {col} manquante dans la table users')
            
            conn.close()
            return True
            
        except Exception as e:
            self.log_issue('CRITICAL', 'Database', 'Erreur lors de l\'initialisation de la base de données', e)
            return False
    
    def test_2_injection_tests_loading(self):
        """Test 2: Chargement et validation des tests d'injection"""
        print("\n🧪 Test 2: Chargement et validation des tests d'injection")
        print("-" * 60)
        
        try:
            tests = self.simulator.injection_tests
            
            if len(tests) < 9:
                self.log_issue('HIGH', 'Tests', f'Seulement {len(tests)} tests d\'injection chargés (9 attendus)')
            else:
                print(f"   ✅ {len(tests)} tests d'injection chargés")
            
            # Vérifier les catégories
            categories = set(test.category for test in tests)
            expected_categories = [
                "Authentication Bypass", "Data Extraction", "Blind SQL Injection",
                "Error-based Injection", "Second-order Injection", "WAF Bypass"
            ]
            
            missing_categories = set(expected_categories) - categories
            if missing_categories:
                self.log_issue('MEDIUM', 'Tests', f'Catégories manquantes: {missing_categories}')
            
            # Vérifier les niveaux de difficulté
            difficulties = set(test.difficulty for test in tests)
            expected_difficulties = ["Débutant", "Intermédiaire", "Avancé"]
            
            missing_difficulties = set(expected_difficulties) - difficulties
            if missing_difficulties:
                self.log_issue('MEDIUM', 'Tests', f'Niveaux de difficulté manquants: {missing_difficulties}')
            
            # Vérifier la structure des tests
            for test in tests:
                if not test.payload:
                    self.log_issue('HIGH', 'Tests', f'Test {test.test_id} sans payload')
                if not test.expected_behavior:
                    self.log_issue('LOW', 'Tests', f'Test {test.test_id} sans comportement attendu')
            
            print(f"   ✅ Tests d'injection validés")
            return True
            
        except Exception as e:
            self.log_issue('CRITICAL', 'Tests', 'Erreur lors du chargement des tests d\'injection', e)
            return False
    
    def test_3_vulnerable_queries_validation(self):
        """Test 3: Validation des requêtes vulnérables"""
        print("\n🔍 Test 3: Validation des requêtes vulnérables")
        print("-" * 60)
        
        try:
            queries = self.simulator.vulnerable_queries
            
            if len(queries) < 4:
                self.log_issue('HIGH', 'Queries', f'Seulement {len(queries)} requêtes vulnérables (4 attendues)')
            else:
                print(f"   ✅ {len(queries)} requêtes vulnérables chargées")
            
            # Vérifier chaque requête
            for query in queries:
                # Vérifier le template SQL
                if '{}' not in query.sql_template:
                    self.log_issue('HIGH', 'Queries', f'Requête {query.query_id} sans placeholder pour injection')
                
                # Vérifier les paramètres
                if not query.parameters:
                    self.log_issue('HIGH', 'Queries', f'Requête {query.query_id} sans paramètres définis')
                
                # Compter les placeholders vs paramètres
                placeholder_count = query.sql_template.count('{}')
                param_count = len(query.parameters)
                
                if placeholder_count != param_count:
                    self.log_issue('HIGH', 'Queries', 
                                 f'Requête {query.query_id}: {placeholder_count} placeholders mais {param_count} paramètres')
            
            print(f"   ✅ Requêtes vulnérables validées")
            return True
            
        except Exception as e:
            self.log_issue('CRITICAL', 'Queries', 'Erreur lors de la validation des requêtes', e)
            return False
    
    def test_4_sql_injection_execution(self):
        """Test 4: Exécution des injections SQL et détection d'erreurs"""
        print("\n🎯 Test 4: Exécution des injections SQL et détection d'erreurs")
        print("-" * 60)
        
        try:
            # Test des injections basiques
            basic_tests = [t for t in self.simulator.injection_tests if t.difficulty == "Débutant"]
            login_query = next(q for q in self.simulator.vulnerable_queries if q.query_id == "login_001")
            
            union_errors = 0
            statement_errors = 0
            parameter_errors = 0
            
            for test in basic_tests:
                try:
                    result = self.simulator.test_injection(test, login_query)
                    
                    if not result.success and result.error_message:
                        if "UNION do not have the same number of result columns" in result.error_message:
                            union_errors += 1
                            self.log_issue('HIGH', 'SQL Injection', 
                                         f'Erreur UNION dans test {test.test_id}: colonnes incompatibles')
                        
                        elif "You can only execute one statement at a time" in result.error_message:
                            statement_errors += 1
                            self.log_issue('HIGH', 'SQL Injection', 
                                         f'Erreur multi-statement dans test {test.test_id}')
                        
                        elif "out of range for positional args" in result.error_message:
                            parameter_errors += 1
                            self.log_issue('HIGH', 'SQL Injection', 
                                         f'Erreur paramètres dans test {test.test_id}')
                
                except Exception as e:
                    self.log_issue('HIGH', 'SQL Injection', f'Exception lors du test {test.test_id}', e)
            
            # Test avec différentes requêtes
            search_query = next(q for q in self.simulator.vulnerable_queries if q.query_id == "search_001")
            union_test = next((t for t in self.simulator.injection_tests if "Union" in t.name), None)
            
            if union_test:
                try:
                    result = self.simulator.test_injection(union_test, search_query)
                    if not result.success and "UNION" in result.error_message:
                        self.log_issue('HIGH', 'SQL Injection', 
                                     'Erreur UNION sur requête de recherche - payload incompatible')
                except Exception as e:
                    self.log_issue('HIGH', 'SQL Injection', 'Exception lors du test UNION', e)
            
            print(f"   ⚠️  {union_errors} erreurs UNION détectées")
            print(f"   ⚠️  {statement_errors} erreurs multi-statement détectées")
            print(f"   ⚠️  {parameter_errors} erreurs de paramètres détectées")
            
            return True
            
        except Exception as e:
            self.log_issue('CRITICAL', 'SQL Injection', 'Erreur lors des tests d\'injection', e)
            return False
    
    def test_5_simulation_workflow(self):
        """Test 5: Workflow de simulation complète"""
        print("\n🔄 Test 5: Workflow de simulation complète")
        print("-" * 60)
        
        try:
            # Test simulation basique
            categories = ["Authentication Bypass"]
            queries = ["login_001"]
            
            start_time = time.time()
            report = self.simulator.run_simulation(categories, queries)
            duration = time.time() - start_time
            
            # Vérifications du rapport
            if report.total_tests <= 0:
                self.log_issue('CRITICAL', 'Simulation', 'Aucun test exécuté dans la simulation')
                return False
            
            if duration > 10.0:
                self.log_issue('MEDIUM', 'Performance', f'Simulation lente: {duration:.2f}s pour {report.total_tests} tests')
            
            if report.risk_score < 0 or report.risk_score > 100:
                self.log_issue('HIGH', 'Simulation', f'Score de risque invalide: {report.risk_score}')
            
            if len(report.test_results) != report.total_tests:
                self.log_issue('HIGH', 'Simulation', 'Nombre de résultats incohérent avec le total des tests')
            
            print(f"   ✅ Simulation terminée: {report.total_tests} tests en {duration:.2f}s")
            print(f"   ✅ Score de risque: {report.risk_score:.1f}/100")
            print(f"   ✅ Vulnérabilités trouvées: {report.vulnerabilities_found}")
            
            # Test simulation étendue
            categories = ["Authentication Bypass", "Data Extraction"]
            queries = ["login_001", "search_001"]
            
            extended_report = self.simulator.run_simulation(categories, queries)
            
            if extended_report.total_tests <= report.total_tests:
                self.log_issue('MEDIUM', 'Simulation', 'Simulation étendue n\'a pas plus de tests')
            
            print(f"   ✅ Simulation étendue: {extended_report.total_tests} tests")
            
            return True
            
        except Exception as e:
            self.log_issue('CRITICAL', 'Simulation', 'Erreur lors de la simulation', e)
            return False
    
    def test_6_report_generation(self):
        """Test 6: Génération de rapports"""
        print("\n📄 Test 6: Génération de rapports")
        print("-" * 60)
        
        try:
            # Générer des données de test
            categories = ["Authentication Bypass"]
            queries = ["login_001"]
            report = self.simulator.run_simulation(categories, queries)
            
            # Test rapport JSON
            json_report = self.simulator.generate_report(report, 'json')
            
            if not json_report:
                self.log_issue('HIGH', 'Reports', 'Rapport JSON vide')
                return False
            
            try:
                parsed_json = json.loads(json_report)
                if 'session_id' not in parsed_json:
                    self.log_issue('HIGH', 'Reports', 'Session ID manquant dans le rapport JSON')
                if 'total_tests' not in parsed_json:
                    self.log_issue('HIGH', 'Reports', 'Total tests manquant dans le rapport JSON')
            except json.JSONDecodeError as e:
                self.log_issue('HIGH', 'Reports', 'Rapport JSON invalide', e)
            
            print("   ✅ Rapport JSON généré et valide")
            
            # Test rapport HTML
            html_report = self.simulator.generate_report(report, 'html')
            
            if not html_report:
                self.log_issue('HIGH', 'Reports', 'Rapport HTML vide')
                return False
            
            if '<html>' not in html_report:
                self.log_issue('HIGH', 'Reports', 'Rapport HTML sans structure HTML valide')
            
            if report.session_id not in html_report:
                self.log_issue('MEDIUM', 'Reports', 'Session ID manquant dans le rapport HTML')
            
            print("   ✅ Rapport HTML généré avec contenu")
            
            return True
            
        except Exception as e:
            self.log_issue('CRITICAL', 'Reports', 'Erreur lors de la génération de rapports', e)
            return False
    
    def test_7_web_interface(self):
        """Test 7: Interface web Flask"""
        print("\n🌐 Test 7: Interface web Flask")
        print("-" * 60)
        
        try:
            # Créer l'application web
            app = self.simulator.create_web_interface()
            
            if not app:
                self.log_issue('CRITICAL', 'Web Interface', 'Application Flask non créée')
                return False
            
            print("   ✅ Application Flask créée")
            
            # Tester avec un client de test
            with app.test_client() as client:
                # Test page d'accueil
                response = client.get('/')
                if response.status_code != 200:
                    self.log_issue('HIGH', 'Web Interface', f'Page d\'accueil inaccessible: {response.status_code}')
                else:
                    print("   ✅ Page d'accueil accessible")
                
                # Test endpoint simulation
                try:
                    response = client.post('/simulate', 
                                         json={'categories': ['Authentication Bypass'], 'queries': ['login_001']})
                    if response.status_code != 200:
                        self.log_issue('HIGH', 'Web Interface', f'Endpoint simulation échoué: {response.status_code}')
                    else:
                        data = response.get_json()
                        if 'total_tests' not in data:
                            self.log_issue('HIGH', 'Web Interface', 'Réponse simulation incomplète')
                        else:
                            print("   ✅ Endpoint simulation fonctionnel")
                except Exception as e:
                    self.log_issue('HIGH', 'Web Interface', 'Erreur endpoint simulation', e)
                
                # Test endpoint test manuel
                try:
                    response = client.post('/test_manual', 
                                         json={'query': 'login_001', 'payload': "' OR '1'='1", 'parameters': []})
                    if response.status_code != 200:
                        self.log_issue('HIGH', 'Web Interface', f'Endpoint test manuel échoué: {response.status_code}')
                    else:
                        print("   ✅ Endpoint test manuel fonctionnel")
                except Exception as e:
                    self.log_issue('HIGH', 'Web Interface', 'Erreur endpoint test manuel', e)
                
                # Test endpoint rapports
                try:
                    response = client.get('/reports')
                    if response.status_code != 200:
                        self.log_issue('HIGH', 'Web Interface', f'Endpoint rapports échoué: {response.status_code}')
                    else:
                        print("   ✅ Endpoint rapports fonctionnel")
                except Exception as e:
                    self.log_issue('HIGH', 'Web Interface', 'Erreur endpoint rapports', e)
            
            return True
            
        except Exception as e:
            self.log_issue('CRITICAL', 'Web Interface', 'Erreur lors du test de l\'interface web', e)
            return False
    
    def test_8_cli_interface(self):
        """Test 8: Interface CLI"""
        print("\n🖥️ Test 8: Interface CLI")
        print("-" * 60)
        
        try:
            # Test de l'aide
            result = subprocess.run(
                [sys.executable, '/app/13-simulateur-attaques-sql/sql_injection_simulator.py', '--help'],
                capture_output=True,
                text=True,
                timeout=10
            )
            
            if result.returncode != 0:
                self.log_issue('HIGH', 'CLI', f'Code de retour CLI incorrect: {result.returncode}')
                return False
            
            # Vérifier les options disponibles
            required_options = ['simulate', 'web', 'categories', 'queries', 'output', 'format', 'detailed']
            for option in required_options:
                if option not in result.stdout:
                    self.log_issue('MEDIUM', 'CLI', f'Option --{option} manquante dans l\'aide')
            
            print("   ✅ Interface CLI fonctionnelle")
            print("   ✅ Options disponibles validées")
            
            # Test simulation CLI rapide
            try:
                result = subprocess.run(
                    [sys.executable, '/app/13-simulateur-attaques-sql/sql_injection_simulator.py', 
                     '--simulate', '--categories', 'Authentication Bypass', '--queries', 'login_001'],
                    capture_output=True,
                    text=True,
                    timeout=30
                )
                
                if result.returncode != 0:
                    self.log_issue('HIGH', 'CLI', f'Simulation CLI échouée: {result.returncode}')
                    if result.stderr:
                        self.log_issue('HIGH', 'CLI', f'Erreur CLI: {result.stderr}')
                else:
                    print("   ✅ Simulation CLI fonctionnelle")
                    
            except subprocess.TimeoutExpired:
                self.log_issue('MEDIUM', 'CLI', 'Simulation CLI trop lente (timeout)')
            
            return True
            
        except Exception as e:
            self.log_issue('CRITICAL', 'CLI', 'Erreur lors du test CLI', e)
            return False
    
    def test_9_data_persistence(self):
        """Test 9: Persistance des données"""
        print("\n💾 Test 9: Persistance des données")
        print("-" * 60)
        
        try:
            # Lancer une simulation pour générer des données
            categories = ["Authentication Bypass"]
            queries = ["login_001"]
            report = self.simulator.run_simulation(categories, queries)
            
            # Vérifier la sauvegarde dans la base
            conn = sqlite3.connect(self.simulator.db_path)
            cursor = conn.cursor()
            
            cursor.execute('SELECT COUNT(*) FROM test_logs WHERE session_id = ?', (self.simulator.session_id,))
            log_count = cursor.fetchone()[0]
            
            if log_count == 0:
                self.log_issue('CRITICAL', 'Data Persistence', 'Aucun log sauvegardé')
                return False
            
            if log_count != report.total_tests:
                self.log_issue('HIGH', 'Data Persistence', f'Logs incomplets: {log_count}/{report.total_tests}')
            
            # Vérifier l'intégrité des données
            cursor.execute('''
                SELECT test_id, query_id, success, vulnerability_detected, risk_level
                FROM test_logs 
                WHERE session_id = ?
            ''', (self.simulator.session_id,))
            
            saved_logs = cursor.fetchall()
            
            for log in saved_logs:
                test_id, query_id, success, vuln_detected, risk_level = log
                
                # Vérifier que les données sont cohérentes
                if risk_level not in ['SAFE', 'LOW', 'MEDIUM', 'HIGH', 'CRITICAL']:
                    self.log_issue('MEDIUM', 'Data Persistence', f'Niveau de risque invalide: {risk_level}')
                
                if success not in [0, 1]:
                    self.log_issue('MEDIUM', 'Data Persistence', f'Flag success invalide: {success}')
            
            print(f"   ✅ {log_count} logs sauvegardés correctement")
            
            conn.close()
            return True
            
        except Exception as e:
            self.log_issue('CRITICAL', 'Data Persistence', 'Erreur lors du test de persistance', e)
            return False
    
    def test_10_performance_stress(self):
        """Test 10: Performance et stress"""
        print("\n⚡ Test 10: Performance et stress")
        print("-" * 60)
        
        try:
            # Test de performance sur simulation
            start_time = time.time()
            
            categories = ["Authentication Bypass", "Data Extraction"]
            queries = ["login_001", "search_001"]
            
            report = self.simulator.run_simulation(categories, queries)
            
            total_time = time.time() - start_time
            
            if total_time > 30.0:
                self.log_issue('MEDIUM', 'Performance', f'Simulation lente: {total_time:.2f}s')
            
            # Calculer la performance par test
            time_per_test = total_time / report.total_tests if report.total_tests > 0 else 0
            
            if time_per_test > 2.0:
                self.log_issue('MEDIUM', 'Performance', f'Tests lents: {time_per_test:.2f}s par test')
            
            print(f"   ✅ Simulation: {total_time:.2f}s pour {report.total_tests} tests")
            print(f"   ✅ Performance: {time_per_test:.3f}s par test")
            
            # Test de stress avec multiples requêtes
            stress_start = time.time()
            stress_count = 0
            
            for i in range(10):
                try:
                    basic_test = self.simulator.injection_tests[0]
                    login_query = self.simulator.vulnerable_queries[0]
                    result = self.simulator.test_injection(basic_test, login_query)
                    if result.success:
                        stress_count += 1
                except Exception as e:
                    self.log_issue('LOW', 'Performance', f'Erreur stress test {i}', e)
            
            stress_time = time.time() - stress_start
            
            if stress_count < 8:
                self.log_issue('MEDIUM', 'Performance', f'Tests de stress échoués: {stress_count}/10')
            
            print(f"   ✅ Tests de stress: {stress_count}/10 réussis en {stress_time:.2f}s")
            
            return True
            
        except Exception as e:
            self.log_issue('CRITICAL', 'Performance', 'Erreur lors des tests de performance', e)
            return False
    
    def run_all_tests(self):
        """Lancer tous les tests backend"""
        print("=" * 80)
        print("🧪 TESTS BACKEND COMPLETS - SIMULATEUR D'ATTAQUES SQL")
        print("=" * 80)
        
        self.setup_test_environment()
        
        tests = [
            ("Initialisation Base de Données", self.test_1_database_initialization),
            ("Chargement Tests d'Injection", self.test_2_injection_tests_loading),
            ("Validation Requêtes Vulnérables", self.test_3_vulnerable_queries_validation),
            ("Exécution Injections SQL", self.test_4_sql_injection_execution),
            ("Workflow Simulation", self.test_5_simulation_workflow),
            ("Génération Rapports", self.test_6_report_generation),
            ("Interface Web", self.test_7_web_interface),
            ("Interface CLI", self.test_8_cli_interface),
            ("Persistance Données", self.test_9_data_persistence),
            ("Performance et Stress", self.test_10_performance_stress)
        ]
        
        passed = 0
        failed = 0
        
        for test_name, test_func in tests:
            try:
                print(f"\n{'='*20} {test_name} {'='*20}")
                result = test_func()
                if result:
                    self.test_results.append((test_name, "PASSED", None))
                    passed += 1
                    print(f"✅ {test_name} - RÉUSSI")
                else:
                    self.test_results.append((test_name, "FAILED", "Test returned False"))
                    failed += 1
                    print(f"❌ {test_name} - ÉCHOUÉ")
            except Exception as e:
                self.test_results.append((test_name, "FAILED", str(e)))
                print(f"❌ {test_name} - EXCEPTION: {str(e)}")
                failed += 1
        
        # Résumé des résultats
        print(f"\n{'='*80}")
        print("📊 RÉSUMÉ DES TESTS BACKEND")
        print(f"{'='*80}")
        print(f"✅ Tests réussis: {passed}")
        print(f"❌ Tests échoués: {failed}")
        print(f"📈 Taux de réussite: {(passed/(passed+failed)*100):.1f}%")
        
        # Résumé des problèmes trouvés
        if self.issues_found:
            print(f"\n🚨 PROBLÈMES IDENTIFIÉS ({len(self.issues_found)} total):")
            
            # Grouper par sévérité
            by_severity = {}
            for issue in self.issues_found:
                severity = issue['severity']
                if severity not in by_severity:
                    by_severity[severity] = []
                by_severity[severity].append(issue)
            
            for severity in ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW']:
                if severity in by_severity:
                    issues = by_severity[severity]
                    print(f"\n{severity} ({len(issues)} problèmes):")
                    for issue in issues:
                        print(f"  • {issue['component']}: {issue['description']}")
                        if issue['error']:
                            print(f"    Erreur: {issue['error']}")
        else:
            print("\n🎉 AUCUN PROBLÈME CRITIQUE IDENTIFIÉ!")
        
        # Nettoyage
        self.cleanup_test_environment()
        
        return passed, failed, self.issues_found


def main():
    """Fonction principale"""
    try:
        tester = SQLInjectionBackendTests()
        passed, failed, issues = tester.run_all_tests()
        
        # Code de sortie
        exit_code = 0 if failed == 0 else 1
        
        if exit_code == 0:
            print(f"\n🎉 TOUS LES TESTS BACKEND ONT RÉUSSI !")
        else:
            print(f"\n💥 {failed} TEST(S) BACKEND ONT ÉCHOUÉ")
        
        # Afficher les problèmes critiques
        critical_issues = [i for i in issues if i['severity'] == 'CRITICAL']
        if critical_issues:
            print(f"\n🔴 {len(critical_issues)} PROBLÈME(S) CRITIQUE(S) À CORRIGER IMMÉDIATEMENT")
        
        return exit_code, issues
        
    except KeyboardInterrupt:
        print(f"\n⚠️ Tests interrompus par l'utilisateur")
        return 130, []
    except Exception as e:
        print(f"\n💥 Erreur fatale lors des tests: {e}")
        return 1, []


if __name__ == '__main__':
    exit_code, issues = main()
    sys.exit(exit_code)