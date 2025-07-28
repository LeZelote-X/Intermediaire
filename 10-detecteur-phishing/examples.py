#!/usr/bin/env python3
"""
Exemples d'utilisation du détecteur de phishing
"""

import os
import sys
import json
from datetime import datetime
from phishing_detector import PhishingDetector

def test_legitimate_sites():
    """Test avec des sites légitimes"""
    print("🔍 Test avec des sites légitimes")
    print("=" * 50)
    
    detector = PhishingDetector()
    legitimate_sites = [
        "https://www.google.com",
        "https://www.github.com",
        "https://www.python.org"
    ]
    
    for site in legitimate_sites:
        try:
            result = detector.analyze_url(site)
            print(f"✅ {site}: {result.risk_level} (Score: {result.risk_score:.1f})")
        except Exception as e:
            print(f"❌ {site}: Erreur - {str(e)}")
    
    print()

def test_suspicious_patterns():
    """Test avec des patterns suspects"""
    print("🚨 Test avec des patterns suspects")
    print("=" * 50)
    
    detector = PhishingDetector()
    suspicious_urls = [
        "https://192.168.1.1/login",
        "https://verify-account-login.tk",
        "https://secure-paypal-verification.com",
        "https://sub1.sub2.sub3.sub4.example.com",
        "https://example.com?redirect=http://evil.com"
    ]
    
    for url in suspicious_urls:
        try:
            result = detector.analyze_url(url)
            print(f"⚠️  {url}: {result.risk_level} (Score: {result.risk_score:.1f})")
            if result.indicators:
                print(f"   Indicateurs: {len(result.indicators)}")
                for indicator in result.indicators[:3]:  # Afficher les 3 premiers
                    print(f"   - {indicator}")
        except Exception as e:
            print(f"❌ {url}: Erreur - {str(e)}")
    
    print()

def test_domain_similarity():
    """Test de similarité de domaines"""
    print("🔄 Test de similarité de domaines")
    print("=" * 50)
    
    detector = PhishingDetector()
    similar_domains = [
        "https://goog1e.com",      # 1 au lieu de l
        "https://facebooK.com",    # K majuscule
        "https://amaz0n.com",      # 0 au lieu de o
        "https://paypaI.com",      # I majuscule au lieu de l
        "https://microsofT.com"    # T majuscule
    ]
    
    for domain in similar_domains:
        try:
            result = detector.analyze_url(domain)
            print(f"🔍 {domain}: {result.risk_level} (Score: {result.risk_score:.1f})")
            similarity_indicators = [ind for ind in result.indicators if 'similaire' in ind.lower()]
            for indicator in similarity_indicators:
                print(f"   - {indicator}")
        except Exception as e:
            print(f"❌ {domain}: Erreur - {str(e)}")
    
    print()

def test_malicious_domains():
    """Test avec des domaines malveillants"""
    print("🔴 Test avec des domaines malveillants")
    print("=" * 50)
    
    detector = PhishingDetector()
    
    # Ajouter des domaines malveillants de test
    malicious_domains = [
        "phishing-test.com",
        "fake-bank-login.net",
        "urgent-verification.org"
    ]
    
    # Ajouter à la base
    import sqlite3
    conn = sqlite3.connect(detector.db_path)
    cursor = conn.cursor()
    
    for domain in malicious_domains:
        cursor.execute('''
            INSERT OR IGNORE INTO malicious_domains 
            (domain, category, date_added, source)
            VALUES (?, ?, ?, ?)
        ''', (domain, 'test', datetime.now().isoformat(), 'example'))
    
    conn.commit()
    conn.close()
    
    # Recharger les domaines
    detector.load_malicious_domains()
    
    # Tester
    for domain in malicious_domains:
        try:
            result = detector.analyze_url(f"https://{domain}")
            print(f"🔴 https://{domain}: {result.risk_level} (Score: {result.risk_score:.1f})")
            malicious_indicators = [ind for ind in result.indicators if 'malveillant' in ind.lower()]
            for indicator in malicious_indicators:
                print(f"   - {indicator}")
        except Exception as e:
            print(f"❌ https://{domain}: Erreur - {str(e)}")
    
    print()

def test_batch_analysis():
    """Test d'analyse en lot"""
    print("📊 Test d'analyse en lot")
    print("=" * 50)
    
    detector = PhishingDetector()
    
    # Créer une liste d'URLs mixtes
    urls = [
        "https://www.google.com",
        "https://192.168.1.1/admin",
        "https://secure-login.tk",
        "https://www.github.com",
        "https://verify-account-now.com"
    ]
    
    print(f"Analyse de {len(urls)} URLs...")
    
    try:
        results = detector.batch_analyze(urls)
        
        # Résumé des résultats
        risk_levels = {}
        for result in results:
            risk_levels[result.risk_level] = risk_levels.get(result.risk_level, 0) + 1
        
        print(f"Résultats:")
        for level, count in sorted(risk_levels.items()):
            print(f"  {level}: {count} site(s)")
        
        # Détails des sites à risque
        risky_sites = [r for r in results if r.risk_score > 40]
        if risky_sites:
            print(f"\nSites à risque:")
            for result in risky_sites:
                print(f"  - {result.url}: {result.risk_level} ({result.risk_score:.1f})")
    
    except Exception as e:
        print(f"❌ Erreur lors de l'analyse en lot: {str(e)}")
    
    print()

def generate_sample_report():
    """Générer un rapport d'exemple"""
    print("📋 Génération d'un rapport d'exemple")
    print("=" * 50)
    
    detector = PhishingDetector()
    
    # Générer des rapports
    try:
        json_report = detector.generate_report('json')
        html_report = detector.generate_report('html')
        
        # Sauvegarder les rapports
        with open('sample_report.json', 'w') as f:
            f.write(json_report)
        
        with open('sample_report.html', 'w') as f:
            f.write(html_report)
        
        print("✅ Rapports générés:")
        print("   - sample_report.json")
        print("   - sample_report.html")
        
        # Afficher un résumé
        data = json.loads(json_report)
        print(f"\nRésumé des statistiques:")
        print(f"  Total des scans: {data['total_scans']}")
        print(f"  Phishing détecté: {data['phishing_detected']}")
        print(f"  Taux de détection: {data['detection_rate']:.1f}%")
        
    except Exception as e:
        print(f"❌ Erreur lors de la génération du rapport: {str(e)}")
    
    print()

def main():
    """Fonction principale des exemples"""
    print("🎣 Exemples d'utilisation du Détecteur de Phishing")
    print("=" * 60)
    print()
    
    # Exécuter tous les exemples
    test_legitimate_sites()
    test_suspicious_patterns()
    test_domain_similarity()
    test_malicious_domains()
    test_batch_analysis()
    generate_sample_report()
    
    print("✅ Tous les exemples ont été exécutés!")
    print("📊 Consultez les fichiers sample_report.json et sample_report.html")

if __name__ == "__main__":
    main()