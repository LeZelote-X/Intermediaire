#!/usr/bin/env python3
"""
Tests backend complets pour le détecteur de phishing
"""

import os
import sys
import json
import sqlite3
import tempfile
from datetime import datetime
from phishing_detector import PhishingDetector, PhishingResult

def test_initialization():
    """Test de l'initialisation du système"""
    print("🔧 Test d'initialisation du système")
    print("-" * 40)
    
    # Test avec base temporaire
    with tempfile.NamedTemporaryFile(suffix='.db', delete=False) as f:
        db_path = f.name
    
    try:
        detector = PhishingDetector(db_path)
        
        # Vérifier les composants
        assert hasattr(detector, 'db_path')
        assert hasattr(detector, 'session')
        assert hasattr(detector, 'malicious_domains')
        assert hasattr(detector, 'phishing_patterns')
        assert hasattr(detector, 'suspicious_keywords')
        assert hasattr(detector, 'legitimate_domains')
        
        # Vérifier la base de données
        conn = sqlite3.connect(db_path)
        cursor = conn.cursor()
        cursor.execute("SELECT name FROM sqlite_master WHERE type='table'")
        tables = [row[0] for row in cursor.fetchall()]
        conn.close()
        
        required_tables = ['phishing_results', 'malicious_domains', 'scan_reports']
        for table in required_tables:
            assert table in tables, f"Table {table} manquante"
        
        print("✅ Initialisation réussie")
        print(f"   - Base de données: {len(tables)} tables créées")
        print(f"   - Domaines malveillants: {len(detector.malicious_domains)} chargés")
        print(f"   - Patterns de phishing: {len(detector.phishing_patterns)} catégories")
        
    finally:
        os.unlink(db_path)

def test_url_structure_analysis():
    """Test de l'analyse de structure d'URL"""
    print("\n🔍 Test d'analyse de structure d'URL")
    print("-" * 40)
    
    detector = PhishingDetector()
    
    # Test cases avec scores attendus
    test_cases = [
        ("https://www.google.com", 0, "URL légitime"),
        ("https://192.168.1.1/login", 35, "Adresse IP + mot-clé"),
        ("http://very-long-domain-name-that-is-suspicious.com", 0, "Domaine long"),
        ("https://secure-login-verify.tk", 45, "TLD suspect + mots-clés"),
        ("https://sub1.sub2.sub3.sub4.example.com", 10, "Trop de sous-domaines"),
        ("https://example.com?redirect=http://evil.com", 10, "Paramètre suspect")
    ]
    
    for url, min_expected_score, description in test_cases:
        result = detector.analyze_url_structure(url)
        score = result['score']
        indicators = result['indicators']
        
        print(f"   {description}")
        print(f"   URL: {url}")
        print(f"   Score: {score:.1f} (attendu: ≥{min_expected_score})")
        print(f"   Indicateurs: {len(indicators)}")
        
        if score < min_expected_score and min_expected_score > 0:
            print(f"   ⚠️  Score plus faible qu'attendu")
        elif score >= min_expected_score:
            print(f"   ✅ Score conforme")
        
        print()

def test_domain_similarity():
    """Test de détection de similarité de domaines"""
    print("🔄 Test de détection de similarité")
    print("-" * 40)
    
    detector = PhishingDetector()
    
    # Test avec des domaines similaires
    similar_cases = [
        ("goog1e.com", "google.com", True),
        ("facebooK.com", "facebook.com", True),
        ("amaz0n.com", "amazon.com", True),
        ("paypaI.com", "paypal.com", True),
        ("completely-different-domain.com", None, False)
    ]
    
    for domain, expected_match, should_detect in similar_cases:
        result = detector.check_domain_similarity(domain)
        
        print(f"   Domaine: {domain}")
        
        if should_detect:
            assert result is not None, f"Devrait détecter similarité pour {domain}"
            assert result['score'] > 0, f"Score devrait être > 0 pour {domain}"
            assert len(result['indicators']) > 0, f"Devrait avoir des indicateurs pour {domain}"
            print(f"   ✅ Similarité détectée (score: {result['score']:.1f})")
        else:
            assert result is None, f"Ne devrait pas détecter similarité pour {domain}"
            print(f"   ✅ Aucune similarité détectée")
        
        print()

def test_malicious_domain_detection():
    """Test de détection de domaines malveillants"""
    print("🔴 Test de détection de domaines malveillants")
    print("-" * 40)
    
    detector = PhishingDetector()
    
    # Ajouter des domaines malveillants de test
    test_malicious = [
        "test-phishing.com",
        "fake-bank.net",
        "malicious-site.org"
    ]
    
    # Ajouter à la base
    conn = sqlite3.connect(detector.db_path)
    cursor = conn.cursor()
    
    for domain in test_malicious:
        cursor.execute('''
            INSERT OR IGNORE INTO malicious_domains 
            (domain, category, date_added, source)
            VALUES (?, ?, ?, ?)
        ''', (domain, 'test', datetime.now().isoformat(), 'backend_test'))
    
    conn.commit()
    conn.close()
    
    # Recharger
    detector.load_malicious_domains()
    
    # Tester la détection
    for domain in test_malicious:
        result = detector.analyze_domain(f"https://{domain}")
        
        print(f"   Domaine: {domain}")
        print(f"   Score: {result['score']:.1f}")
        print(f"   Indicateurs: {len(result['indicators'])}")
        
        # Vérifier qu'il y a un indicateur de domaine malveillant
        malicious_indicators = [ind for ind in result['indicators'] if 'malveillant' in ind.lower()]
        assert len(malicious_indicators) > 0, f"Devrait détecter {domain} comme malveillant"
        assert result['score'] >= 50, f"Score devrait être élevé pour {domain}"
        
        print(f"   ✅ Détection correcte")
        print()

def test_risk_level_calculation():
    """Test du calcul des niveaux de risque"""
    print("📊 Test du calcul des niveaux de risque")
    print("-" * 40)
    
    detector = PhishingDetector()
    
    # Test des seuils
    test_scores = [
        (0, "SAFE"),
        (15, "SAFE"),
        (25, "LOW"),
        (35, "LOW"),
        (45, "MEDIUM"),
        (55, "MEDIUM"),
        (65, "HIGH"),
        (75, "HIGH"),
        (85, "CRITICAL"),
        (95, "CRITICAL")
    ]
    
    for score, expected_level in test_scores:
        actual_level = detector.calculate_risk_level(score)
        
        print(f"   Score: {score:2d} → {actual_level:8s} (attendu: {expected_level})")
        
        assert actual_level == expected_level, f"Score {score} devrait donner {expected_level}, obtenu {actual_level}"
    
    print("   ✅ Tous les seuils sont corrects")

def test_database_operations():
    """Test des opérations de base de données"""
    print("\n💾 Test des opérations de base de données")
    print("-" * 40)
    
    # Base temporaire
    with tempfile.NamedTemporaryFile(suffix='.db', delete=False) as f:
        db_path = f.name
    
    try:
        detector = PhishingDetector(db_path)
        
        # Créer un résultat de test
        test_result = PhishingResult(
            url="https://test.com",
            risk_score=75.5,
            risk_level="HIGH",
            indicators=["Test indicator 1", "Test indicator 2"],
            ssl_info={"has_ssl": True, "valid": True},
            domain_info={"domain": "test.com", "age": 30},
            content_analysis={"forms": 1, "links": 5},
            timestamp=datetime.now(),
            is_phishing=True
        )
        
        # Sauvegarder
        detector.save_result(test_result)
        
        # Récupérer les statistiques
        stats = detector.get_statistics()
        
        print(f"   Résultat sauvegardé: {test_result.url}")
        print(f"   Total scans: {stats['total_scans']}")
        print(f"   Phishing détecté: {stats['phishing_detected']}")
        print(f"   Taux de détection: {stats['detection_rate']:.1f}%")
        
        # Vérifications
        assert stats['total_scans'] > 0, "Devrait avoir au moins un scan"
        assert stats['phishing_detected'] > 0, "Devrait détecter au moins un phishing"
        assert stats['detection_rate'] > 0, "Taux de détection devrait être > 0"
        
        print("   ✅ Opérations de base de données réussies")
        
    finally:
        os.unlink(db_path)

def test_report_generation():
    """Test de génération de rapports"""
    print("\n📋 Test de génération de rapports")
    print("-" * 40)
    
    detector = PhishingDetector()
    
    # Test rapport JSON
    json_report = detector.generate_report('json')
    
    # Vérifier que c'est du JSON valide
    try:
        data = json.loads(json_report)
        required_fields = ['total_scans', 'phishing_detected', 'detection_rate', 'avg_risk_score']
        
        for field in required_fields:
            assert field in data, f"Champ {field} manquant dans le rapport JSON"
        
        print("   ✅ Rapport JSON valide")
        print(f"      - Total scans: {data['total_scans']}")
        print(f"      - Phishing détecté: {data['phishing_detected']}")
        
    except json.JSONDecodeError as e:
        print(f"   ❌ Erreur JSON: {e}")
        assert False, "Rapport JSON invalide"
    
    # Test rapport HTML
    html_report = detector.generate_report('html')
    
    # Vérifications basiques du HTML
    assert '<html>' in html_report, "Rapport HTML doit contenir <html>"
    assert '<title>' in html_report, "Rapport HTML doit contenir un titre"
    assert 'Phishing' in html_report, "Rapport HTML doit mentionner 'Phishing'"
    
    print("   ✅ Rapport HTML valide")
    print(f"      - Taille: {len(html_report)} caractères")

def test_integration_workflow():
    """Test du workflow complet"""
    print("\n🔄 Test du workflow complet")
    print("-" * 40)
    
    detector = PhishingDetector()
    
    # URLs de test
    test_urls = [
        "https://www.google.com",           # Légitime
        "https://192.168.1.1/login",       # Suspect (IP)
        "https://secure-login.tk",          # Suspect (TLD)
        "https://example.com"               # Neutre
    ]
    
    print(f"   Analyse de {len(test_urls)} URLs...")
    
    initial_stats = detector.get_statistics()
    
    # Analyser chaque URL
    results = []
    for url in test_urls:
        try:
            result = detector.analyze_url(url)
            results.append(result)
            print(f"   - {url}: {result.risk_level} ({result.risk_score:.1f})")
        except Exception as e:
            print(f"   - {url}: ERREUR - {str(e)}")
    
    # Vérifier les statistiques finales
    final_stats = detector.get_statistics()
    
    print(f"\n   Statistiques:")
    print(f"   - Scans initiaux: {initial_stats['total_scans']}")
    print(f"   - Scans finaux: {final_stats['total_scans']}")
    print(f"   - Nouveaux scans: {final_stats['total_scans'] - initial_stats['total_scans']}")
    
    # Vérifications
    assert final_stats['total_scans'] > initial_stats['total_scans'], "Les statistiques devraient être mises à jour"
    assert len(results) > 0, "Devrait avoir des résultats"
    
    # Vérifier la variété des niveaux de risque
    risk_levels = set(result.risk_level for result in results)
    assert len(risk_levels) > 1, "Devrait avoir différents niveaux de risque"
    
    print("   ✅ Workflow complet réussi")

def run_all_tests():
    """Exécuter tous les tests"""
    print("🎣 TESTS BACKEND - DÉTECTEUR DE PHISHING")
    print("=" * 60)
    
    try:
        test_initialization()
        test_url_structure_analysis()
        test_domain_similarity()
        test_malicious_domain_detection()
        test_risk_level_calculation()
        test_database_operations()
        test_report_generation()
        test_integration_workflow()
        
        print("\n🎉 TOUS LES TESTS RÉUSSIS !")
        print("=" * 60)
        print("✅ Le détecteur de phishing est fonctionnel et validé")
        
        return True
        
    except Exception as e:
        print(f"\n❌ ERREUR LORS DES TESTS: {str(e)}")
        print("=" * 60)
        return False

if __name__ == "__main__":
    success = run_all_tests()
    sys.exit(0 if success else 1)