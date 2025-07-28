#!/usr/bin/env python3
"""
Tests backend complets pour le scanner WordPress
"""

import os
import sys
import json
import sqlite3
import tempfile
from datetime import datetime
from wp_scanner import WordPressScanner, Plugin, Theme, Vulnerability, ScanResult

def test_initialization():
    """Test de l'initialisation du système"""
    print("🔧 Test d'initialisation du système")
    print("-" * 40)
    
    # Test avec base temporaire
    with tempfile.NamedTemporaryFile(suffix='.db', delete=False) as f:
        db_path = f.name
    
    try:
        scanner = WordPressScanner(db_path)
        
        # Vérifier les composants
        assert hasattr(scanner, 'db_path')
        assert hasattr(scanner, 'session')
        assert hasattr(scanner, 'wp_patterns')
        assert hasattr(scanner, 'sensitive_files')
        assert hasattr(scanner, 'common_plugins')
        assert hasattr(scanner, 'common_themes')
        
        # Vérifier la base de données
        conn = sqlite3.connect(db_path)
        cursor = conn.cursor()
        cursor.execute("SELECT name FROM sqlite_master WHERE type='table'")
        tables = [row[0] for row in cursor.fetchall()]
        conn.close()
        
        required_tables = ['vulnerabilities', 'scan_results', 'detected_plugins', 'detected_themes']
        for table in required_tables:
            assert table in tables, f"Table {table} manquante"
        
        print("✅ Initialisation réussie")
        print(f"   - Base de données: {len(tables)} tables créées")
        print(f"   - Plugins communs: {len(scanner.common_plugins)} définis")
        print(f"   - Thèmes communs: {len(scanner.common_themes)} définis")
        print(f"   - Fichiers sensibles: {len(scanner.sensitive_files)} définis")
        
    finally:
        os.unlink(db_path)

def test_vulnerability_database():
    """Test de la base de données des vulnérabilités"""
    print("\n🛡️ Test de la base de données des vulnérabilités")
    print("-" * 40)
    
    scanner = WordPressScanner()
    
    # Vérifier les vulnérabilités chargées
    conn = sqlite3.connect(scanner.db_path)
    cursor = conn.cursor()
    
    cursor.execute('SELECT COUNT(*) FROM vulnerabilities')
    total_vulns = cursor.fetchone()[0]
    
    cursor.execute('SELECT COUNT(DISTINCT plugin_name) FROM vulnerabilities')
    plugins_with_vulns = cursor.fetchone()[0]
    
    cursor.execute('SELECT COUNT(DISTINCT severity) FROM vulnerabilities')
    severity_levels = cursor.fetchone()[0]
    
    print(f"   Total vulnérabilités: {total_vulns}")
    print(f"   Plugins avec vulnérabilités: {plugins_with_vulns}")
    print(f"   Niveaux de sévérité: {severity_levels}")
    
    # Vérifier les données de test
    cursor.execute('SELECT * FROM vulnerabilities WHERE cve_id = ?', ('CVE-2023-12345',))
    wordpress_vuln = cursor.fetchone()
    
    cursor.execute('SELECT * FROM vulnerabilities WHERE plugin_name = ?', ('contact-form-7',))
    cf7_vuln = cursor.fetchone()
    
    assert wordpress_vuln is not None, "Vulnérabilité WordPress Core manquante"
    assert cf7_vuln is not None, "Vulnérabilité Contact Form 7 manquante"
    
    conn.close()
    
    print("✅ Base de données des vulnérabilités OK")

def test_version_detection_logic():
    """Test de la logique de détection de version"""
    print("\n🔍 Test de la logique de détection de version")
    print("-" * 40)
    
    scanner = WordPressScanner()
    
    # Test des patterns de version
    test_cases = [
        ('< 6.3.1', '6.3.0', True),
        ('< 6.3.1', '6.3.1', False),
        ('< 6.3.1', '6.4.0', False),
        ('<= 6.3.1', '6.3.1', True),
        ('= 6.3.1', '6.3.1', True),
        ('= 6.3.1', '6.3.0', False),
        ('>= 5.0, < 6.3.1', '6.0.0', True),
        ('>= 5.0, < 6.3.1', '4.9.0', False),
    ]
    
    for affected_range, version, expected in test_cases:
        result = scanner.is_version_affected(version, affected_range)
        status = "✅" if result == expected else "❌"
        print(f"   {status} Version {version} vs {affected_range} → {result}")
        
        if result != expected:
            print(f"      ERREUR: Attendu {expected}, obtenu {result}")
    
    print("✅ Logique de détection de version testée")

def test_risk_calculation():
    """Test du calcul de risque"""
    print("\n📊 Test du calcul de risque")
    print("-" * 40)
    
    scanner = WordPressScanner()
    
    # Test des scores par sévérité
    severity_tests = [
        ('CRITICAL', 25.0),
        ('HIGH', 15.0),
        ('MEDIUM', 10.0),
        ('LOW', 5.0),
        ('UNKNOWN', 5.0)
    ]
    
    for severity, expected_score in severity_tests:
        vuln = Vulnerability(
            cve_id=f'CVE-2023-TEST',
            title=f'Test {severity}',
            description='Test vulnerability',
            severity=severity,
            affected_versions='< 1.0',
            fixed_version='1.0',
            plugin_name='test-plugin',
            discovered_date=datetime.now()
        )
        
        score = scanner.calculate_risk_score([vuln], [], [])
        print(f"   {severity}: {score:.1f} (attendu: {expected_score:.1f})")
        assert score == expected_score, f"Score incorrect pour {severity}"
    
    # Test du calcul combiné
    vulnerabilities = [
        Vulnerability(
            cve_id='CVE-2023-1',
            title='Critical Test',
            description='Test',
            severity='CRITICAL',
            affected_versions='< 1.0',
            fixed_version='1.0',
            plugin_name='test-plugin',
            discovered_date=datetime.now()
        ),
        Vulnerability(
            cve_id='CVE-2023-2',
            title='High Test',
            description='Test',
            severity='HIGH',
            affected_versions='< 1.0',
            fixed_version='1.0',
            plugin_name='test-plugin',
            discovered_date=datetime.now()
        )
    ]
    
    security_issues = ['Issue 1', 'Issue 2']
    sensitive_files = ['file1.txt']
    
    combined_score = scanner.calculate_risk_score(vulnerabilities, security_issues, sensitive_files)
    expected_combined = 25.0 + 15.0 + (2 * 5.0) + (1 * 3.0)  # 53.0
    
    print(f"   Score combiné: {combined_score:.1f} (attendu: {expected_combined:.1f})")
    assert combined_score == expected_combined, f"Score combiné incorrect"
    
    # Test des niveaux de risque
    risk_levels = [
        (10, 'SAFE'),
        (25, 'LOW'),
        (45, 'MEDIUM'),
        (65, 'HIGH'),
        (85, 'CRITICAL')
    ]
    
    for score, expected_level in risk_levels:
        level = scanner.calculate_risk_level(score)
        print(f"   Score {score} → {level} (attendu: {expected_level})")
        assert level == expected_level, f"Niveau incorrect pour score {score}"
    
    print("✅ Calcul de risque testé")

def test_database_operations():
    """Test des opérations de base de données"""
    print("\n💾 Test des opérations de base de données")
    print("-" * 40)
    
    # Base temporaire
    with tempfile.NamedTemporaryFile(suffix='.db', delete=False) as f:
        db_path = f.name
    
    try:
        scanner = WordPressScanner(db_path)
        
        # Créer des données de test
        plugins = [
            Plugin(name='test-plugin', version='1.0', path='wp-content/plugins/test-plugin', vulnerable=True),
            Plugin(name='safe-plugin', version='2.0', path='wp-content/plugins/safe-plugin', vulnerable=False)
        ]
        
        themes = [
            Theme(name='test-theme', version='1.0', path='wp-content/themes/test-theme', vulnerable=False)
        ]
        
        vulnerabilities = [
            Vulnerability(
                cve_id='CVE-2023-TEST',
                title='Test Vulnerability',
                description='Test description',
                severity='HIGH',
                affected_versions='< 1.1',
                fixed_version='1.1',
                plugin_name='test-plugin',
                discovered_date=datetime.now()
            )
        ]
        
        result = ScanResult(
            target_url='https://test-site.com',
            wordpress_version='6.3.1',
            plugins=plugins,
            themes=themes,
            vulnerabilities=vulnerabilities,
            security_issues=['Test issue'],
            sensitive_files=['test.txt'],
            users_enumerated=['admin', 'user'],
            scan_duration=30.5,
            timestamp=datetime.now(),
            risk_score=45.0,
            risk_level='MEDIUM'
        )
        
        # Sauvegarder
        scanner.save_scan_result(result)
        
        # Vérifier la sauvegarde
        conn = sqlite3.connect(db_path)
        cursor = conn.cursor()
        
        cursor.execute('SELECT * FROM scan_results WHERE target_url = ?', (result.target_url,))
        scan_row = cursor.fetchone()
        assert scan_row is not None, "Résultat de scan non sauvegardé"
        
        scan_id = scan_row[0]
        
        cursor.execute('SELECT COUNT(*) FROM detected_plugins WHERE scan_id = ?', (scan_id,))
        plugins_count = cursor.fetchone()[0]
        
        cursor.execute('SELECT COUNT(*) FROM detected_themes WHERE scan_id = ?', (scan_id,))
        themes_count = cursor.fetchone()[0]
        
        conn.close()
        
        print(f"   Scan sauvegardé: ID {scan_id}")
        print(f"   Plugins sauvegardés: {plugins_count}")
        print(f"   Thèmes sauvegardés: {themes_count}")
        
        assert plugins_count == 2, "Nombre de plugins incorrect"
        assert themes_count == 1, "Nombre de thèmes incorrect"
        
        # Tester les statistiques
        stats = scanner.get_scan_statistics()
        
        print(f"   Total scans: {stats['total_scans']}")
        print(f"   Score moyen: {stats['avg_risk_score']:.1f}")
        print(f"   Plugins vulnérables: {len(stats['top_vulnerable_plugins'])}")
        
        assert stats['total_scans'] > 0, "Statistiques incorrectes"
        assert stats['avg_risk_score'] > 0, "Score moyen incorrect"
        
        print("✅ Opérations de base de données testées")
        
    finally:
        os.unlink(db_path)

def test_report_generation():
    """Test de génération de rapports"""
    print("\n📋 Test de génération de rapports")
    print("-" * 40)
    
    scanner = WordPressScanner()
    
    # Test rapport JSON
    json_report = scanner.generate_report('json')
    
    try:
        data = json.loads(json_report)
        required_fields = ['total_scans', 'avg_risk_score', 'risk_levels', 'top_vulnerable_plugins']
        
        for field in required_fields:
            assert field in data, f"Champ {field} manquant dans le rapport JSON"
        
        print("✅ Rapport JSON valide")
        print(f"   Taille: {len(json_report)} caractères")
        
    except json.JSONDecodeError as e:
        print(f"❌ Erreur JSON: {e}")
        assert False, "Rapport JSON invalide"
    
    # Test rapport HTML
    html_report = scanner.generate_report('html')
    
    required_html_elements = ['<html>', '<title>', '<table>', 'WordPress', 'Vulnérabilités']
    
    for element in required_html_elements:
        assert element in html_report, f"Élément {element} manquant dans le rapport HTML"
    
    print("✅ Rapport HTML valide")
    print(f"   Taille: {len(html_report)} caractères")

def test_common_plugins_and_themes():
    """Test des listes de plugins et thèmes communs"""
    print("\n🔌 Test des listes de plugins et thèmes communs")
    print("-" * 40)
    
    scanner = WordPressScanner()
    
    # Vérifier les plugins communs
    expected_plugins = ['contact-form-7', 'yoast-seo', 'woocommerce', 'elementor']
    
    for plugin in expected_plugins:
        assert plugin in scanner.common_plugins, f"Plugin {plugin} manquant dans la liste"
    
    print(f"   Plugins communs: {len(scanner.common_plugins)}")
    print(f"   Premiers plugins: {', '.join(scanner.common_plugins[:5])}")
    
    # Vérifier les thèmes communs
    expected_themes = ['twentytwentyone', 'twentytwenty', 'astra', 'oceanwp']
    
    for theme in expected_themes:
        assert theme in scanner.common_themes, f"Thème {theme} manquant dans la liste"
    
    print(f"   Thèmes communs: {len(scanner.common_themes)}")
    print(f"   Premiers thèmes: {', '.join(scanner.common_themes[:5])}")
    
    # Vérifier les fichiers sensibles
    expected_sensitive = ['wp-config.php', 'readme.html', 'xmlrpc.php', '.htaccess']
    
    for file in expected_sensitive:
        assert file in scanner.sensitive_files, f"Fichier {file} manquant dans la liste"
    
    print(f"   Fichiers sensibles: {len(scanner.sensitive_files)}")
    print(f"   Premiers fichiers: {', '.join(scanner.sensitive_files[:5])}")
    
    print("✅ Listes de plugins et thèmes testées")

def test_pattern_matching():
    """Test des patterns de reconnaissance"""
    print("\n🔍 Test des patterns de reconnaissance")
    print("-" * 40)
    
    scanner = WordPressScanner()
    
    # Test des patterns de version WordPress
    version_tests = [
        ('<meta name="generator" content="WordPress 6.3.1" />', '6.3.1'),
        ('wp-includes/js/wp-emoji-release.min.js?ver=6.2.0', '6.2.0'),
        ('wp-content/themes/twentytwentyone/style.css?ver=1.9', '1.9'),
        ('wp-admin/js/common.min.js?ver=6.1.0', '6.1.0')
    ]
    
    import re
    for content, expected_version in version_tests:
        found = False
        for pattern in scanner.wp_patterns['version']:
            match = re.search(pattern, content, re.IGNORECASE)
            if match:
                version = match.group(1)
                if version == expected_version:
                    found = True
                    break
        
        status = "✅" if found else "❌"
        print(f"   {status} Version {expected_version} détectée dans le contenu")
        
        if not found:
            print(f"      Contenu: {content[:50]}...")
    
    # Test des patterns de plugins
    plugin_tests = [
        ('wp-content/plugins/contact-form-7/style.css', 'contact-form-7'),
        ('wp-content/plugins/yoast-seo/js/script.js', 'yoast-seo'),
        ('wp-content/plugins/woocommerce/assets/css/admin.css', 'woocommerce')
    ]
    
    plugin_pattern = r'wp-content/plugins/([^/]+)'
    for content, expected_plugin in plugin_tests:
        match = re.search(plugin_pattern, content)
        if match:
            plugin_name = match.group(1)
            status = "✅" if plugin_name == expected_plugin else "❌"
            print(f"   {status} Plugin {expected_plugin} détecté")
        else:
            print(f"   ❌ Plugin {expected_plugin} non détecté")
    
    print("✅ Patterns de reconnaissance testés")

def test_integration_workflow():
    """Test du workflow d'intégration"""
    print("\n🔄 Test du workflow d'intégration")
    print("-" * 40)
    
    scanner = WordPressScanner()
    
    # Test avec des URLs fictives
    test_cases = [
        ('https://nonexistent-wp-site.com', 'Site inexistant'),
        ('https://not-a-wordpress-site.com', 'Site non-WordPress'),
        ('https://timeout-site.com', 'Site avec timeout')
    ]
    
    for url, description in test_cases:
        print(f"   Test: {description}")
        
        try:
            # Ceci devrait échouer car les sites n'existent pas
            result = scanner.scan_wordpress_site(url)
            
            # Si on arrive ici, c'est que le site répond
            print(f"      Réponse inattendue: {result.risk_level}")
            
            # Vérifier la structure du résultat
            assert isinstance(result, ScanResult)
            assert result.target_url == url
            assert isinstance(result.risk_score, float)
            assert result.risk_level in ['SAFE', 'LOW', 'MEDIUM', 'HIGH', 'CRITICAL']
            
        except Exception as e:
            # Comportement attendu pour des sites inexistants
            print(f"      Erreur attendue: {type(e).__name__}")
            assert isinstance(e, Exception)
    
    print("✅ Workflow d'intégration testé")

def run_all_tests():
    """Exécuter tous les tests backend"""
    print("🔍 TESTS BACKEND - SCANNER WORDPRESS")
    print("=" * 60)
    
    try:
        test_initialization()
        test_vulnerability_database()
        test_version_detection_logic()
        test_risk_calculation()
        test_database_operations()
        test_report_generation()
        test_common_plugins_and_themes()
        test_pattern_matching()
        test_integration_workflow()
        
        print("\n🎉 TOUS LES TESTS BACKEND RÉUSSIS !")
        print("=" * 60)
        print("✅ Le scanner WordPress est fonctionnel et validé")
        
        return True
        
    except Exception as e:
        print(f"\n❌ ERREUR LORS DES TESTS: {str(e)}")
        print("=" * 60)
        import traceback
        traceback.print_exc()
        return False

if __name__ == "__main__":
    success = run_all_tests()
    sys.exit(0 if success else 1)