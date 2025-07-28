#!/usr/bin/env python3
"""
Exemples d'utilisation du scanner WordPress
"""

import os
import sys
import json
from datetime import datetime
from wp_scanner import WordPressScanner

def example_basic_scan():
    """Exemple de scan basique"""
    print("🔍 Exemple de scan basique")
    print("=" * 50)
    
    scanner = WordPressScanner()
    
    # URLs de test (sites fictifs pour démonstration)
    test_sites = [
        "https://demo-wordpress.com",
        "https://test-wp-site.org",
        "https://example-blog.net"
    ]
    
    print("Test avec des sites fictifs pour démonstration...")
    
    for site in test_sites:
        print(f"\n🎯 Scan de {site}")
        try:
            result = scanner.scan_wordpress_site(site)
            
            print(f"   Version WordPress: {result.wordpress_version}")
            print(f"   Plugins détectés: {len(result.plugins)}")
            print(f"   Thèmes détectés: {len(result.themes)}")
            print(f"   Vulnérabilités: {len(result.vulnerabilities)}")
            print(f"   Score de risque: {result.risk_score:.1f}/100")
            print(f"   Niveau de risque: {result.risk_level}")
            print(f"   Durée du scan: {result.scan_duration:.2f}s")
            
        except Exception as e:
            print(f"   ❌ Erreur: {str(e)}")
    
    print("\n✅ Exemple de scan basique terminé")

def example_vulnerability_checking():
    """Exemple de vérification des vulnérabilités"""
    print("\n🚨 Exemple de vérification des vulnérabilités")
    print("=" * 50)
    
    scanner = WordPressScanner()
    
    # Créer des plugins de test avec des versions vulnérables
    from wp_scanner import Plugin
    
    test_plugins = [
        Plugin(name='contact-form-7', version='5.8.0', path='wp-content/plugins/contact-form-7'),
        Plugin(name='yoast-seo', version='20.8', path='wp-content/plugins/yoast-seo'),
        Plugin(name='woocommerce', version='8.0.0', path='wp-content/plugins/woocommerce'),
        Plugin(name='elementor', version='3.15.0', path='wp-content/plugins/elementor')
    ]
    
    print("Test de vérification des vulnérabilités sur des plugins...")
    
    # Vérifier les vulnérabilités
    vulnerabilities = scanner.check_vulnerabilities('6.3.0', test_plugins, [])
    
    print(f"\n📊 Résultats:")
    print(f"   Plugins testés: {len(test_plugins)}")
    print(f"   Vulnérabilités trouvées: {len(vulnerabilities)}")
    
    if vulnerabilities:
        print(f"\n🔴 Vulnérabilités détectées:")
        for vuln in vulnerabilities:
            print(f"   - {vuln.cve_id}: {vuln.title}")
            print(f"     Plugin: {vuln.plugin_name}")
            print(f"     Sévérité: {vuln.severity}")
            print(f"     Versions affectées: {vuln.affected_versions}")
            print(f"     Version corrigée: {vuln.fixed_version}")
            print()
    
    # Vérifier les plugins vulnérables
    vulnerable_plugins = [p for p in test_plugins if p.vulnerable]
    print(f"🔌 Plugins vulnérables: {len(vulnerable_plugins)}")
    for plugin in vulnerable_plugins:
        print(f"   - {plugin.name} v{plugin.version}")
        for vuln in plugin.vulnerabilities:
            print(f"     └── {vuln['cve_id']}: {vuln['title']} ({vuln['severity']})")
    
    print("\n✅ Exemple de vérification des vulnérabilités terminé")

def example_security_checks():
    """Exemple de vérifications de sécurité"""
    print("\n🛡️ Exemple de vérifications de sécurité")
    print("=" * 50)
    
    scanner = WordPressScanner()
    
    # Simuler des vérifications de sécurité
    print("Tests de sécurité simulés...")
    
    # Test des fichiers sensibles
    sensitive_files = [
        'wp-config.php',
        'readme.html',
        'xmlrpc.php',
        '.htaccess',
        'debug.log'
    ]
    
    print(f"\n📁 Fichiers sensibles à vérifier: {len(sensitive_files)}")
    for file in sensitive_files:
        print(f"   - {file}")
    
    # Test des problèmes de sécurité communs
    security_issues = [
        "En-tête de sécurité manquant: X-Content-Type-Options",
        "En-tête de sécurité manquant: X-Frame-Options",
        "XML-RPC activé (risque de brute force)",
        "Listing de répertoire activé: wp-content/uploads/",
        "Énumération des utilisateurs possible via API REST"
    ]
    
    print(f"\n⚠️ Problèmes de sécurité détectés: {len(security_issues)}")
    for issue in security_issues:
        print(f"   - {issue}")
    
    # Calcul du score de risque
    from wp_scanner import Vulnerability
    
    test_vulnerabilities = [
        Vulnerability(
            cve_id='CVE-2023-DEMO',
            title='Exemple de vulnérabilité',
            description='Vulnérabilité de démonstration',
            severity='HIGH',
            affected_versions='< 1.0',
            fixed_version='1.0',
            plugin_name='demo-plugin',
            discovered_date=datetime.now()
        )
    ]
    
    risk_score = scanner.calculate_risk_score(test_vulnerabilities, security_issues, sensitive_files)
    risk_level = scanner.calculate_risk_level(risk_score)
    
    print(f"\n📊 Évaluation du risque:")
    print(f"   Score de risque: {risk_score:.1f}/100")
    print(f"   Niveau de risque: {risk_level}")
    
    # Recommandations
    print(f"\n💡 Recommandations:")
    if risk_level == 'CRITICAL':
        print("   🔴 Action immédiate requise!")
        print("   - Mettre à jour tous les plugins vulnérables")
        print("   - Désactiver XML-RPC si non nécessaire")
        print("   - Protéger les fichiers sensibles")
    elif risk_level == 'HIGH':
        print("   🟠 Action requise dans les 24h")
        print("   - Vérifier les mises à jour de sécurité")
        print("   - Configurer les en-têtes de sécurité")
    elif risk_level == 'MEDIUM':
        print("   🟡 Action recommandée dans la semaine")
        print("   - Améliorer la configuration de sécurité")
        print("   - Surveiller les logs")
    else:
        print("   ✅ Configuration de sécurité correcte")
    
    print("\n✅ Exemple de vérifications de sécurité terminé")

def example_report_generation():
    """Exemple de génération de rapports"""
    print("\n📋 Exemple de génération de rapports")
    print("=" * 50)
    
    scanner = WordPressScanner()
    
    # Générer des rapports
    print("Génération de rapports...")
    
    # Rapport JSON
    json_report = scanner.generate_report('json')
    with open('rapport_wordpress.json', 'w') as f:
        f.write(json_report)
    print("✅ Rapport JSON généré: rapport_wordpress.json")
    
    # Rapport HTML
    html_report = scanner.generate_report('html')
    with open('rapport_wordpress.html', 'w') as f:
        f.write(html_report)
    print("✅ Rapport HTML généré: rapport_wordpress.html")
    
    # Afficher un extrait du rapport JSON
    data = json.loads(json_report)
    print(f"\n📊 Extrait du rapport:")
    print(f"   Total des scans: {data['total_scans']}")
    print(f"   Score moyen: {data['avg_risk_score']:.1f}")
    print(f"   Vulnérabilités moyennes: {data['avg_vulnerabilities']:.1f}")
    
    if data['risk_levels']:
        print(f"   Répartition par niveau:")
        for level, count in data['risk_levels'].items():
            print(f"     {level}: {count} sites")
    
    if data['top_vulnerable_plugins']:
        print(f"   Top plugins vulnérables:")
        for plugin, count in data['top_vulnerable_plugins'][:3]:
            print(f"     {plugin}: {count} sites affectés")
    
    print("\n✅ Exemple de génération de rapports terminé")

def example_batch_scanning():
    """Exemple de scan en lot"""
    print("\n📊 Exemple de scan en lot")
    print("=" * 50)
    
    scanner = WordPressScanner()
    
    # Liste de sites à scanner (fictifs)
    sites_to_scan = [
        "https://blog1.example.com",
        "https://shop.example.com",
        "https://news.example.com",
        "https://portfolio.example.com"
    ]
    
    print(f"Scan en lot de {len(sites_to_scan)} sites...")
    
    results = []
    for site in sites_to_scan:
        print(f"\n🔍 Scan de {site}")
        try:
            result = scanner.scan_wordpress_site(site)
            results.append({
                'site': site,
                'success': True,
                'wordpress_version': result.wordpress_version,
                'plugins_count': len(result.plugins),
                'themes_count': len(result.themes),
                'vulnerabilities_count': len(result.vulnerabilities),
                'risk_score': result.risk_score,
                'risk_level': result.risk_level,
                'scan_duration': result.scan_duration
            })
            print(f"   ✅ Score: {result.risk_score:.1f} ({result.risk_level})")
        except Exception as e:
            results.append({
                'site': site,
                'success': False,
                'error': str(e)
            })
            print(f"   ❌ Erreur: {str(e)}")
    
    # Générer un rapport consolidé
    print(f"\n📊 Rapport consolidé:")
    successful_scans = [r for r in results if r['success']]
    failed_scans = [r for r in results if not r['success']]
    
    print(f"   Scans réussis: {len(successful_scans)}/{len(results)}")
    print(f"   Scans échoués: {len(failed_scans)}/{len(results)}")
    
    if successful_scans:
        avg_score = sum(r['risk_score'] for r in successful_scans) / len(successful_scans)
        print(f"   Score moyen: {avg_score:.1f}")
        
        # Compter les niveaux de risque
        risk_levels = {}
        for result in successful_scans:
            level = result['risk_level']
            risk_levels[level] = risk_levels.get(level, 0) + 1
        
        print(f"   Répartition des risques:")
        for level, count in sorted(risk_levels.items()):
            print(f"     {level}: {count} sites")
    
    # Sauvegarder le rapport
    with open('rapport_batch.json', 'w') as f:
        json.dump(results, f, indent=2)
    
    print("\n✅ Rapport batch sauvegardé: rapport_batch.json")
    print("✅ Exemple de scan en lot terminé")

def example_custom_vulnerability():
    """Exemple d'ajout de vulnérabilité personnalisée"""
    print("\n🔧 Exemple d'ajout de vulnérabilité personnalisée")
    print("=" * 50)
    
    scanner = WordPressScanner()
    
    # Ajouter une vulnérabilité personnalisée
    import sqlite3
    
    conn = sqlite3.connect(scanner.db_path)
    cursor = conn.cursor()
    
    # Nouvelle vulnérabilité
    custom_vuln = {
        'cve_id': 'CVE-2024-CUSTOM',
        'title': 'Vulnérabilité personnalisée de démonstration',
        'description': 'Exemple de vulnérabilité ajoutée manuellement',
        'severity': 'MEDIUM',
        'affected_versions': '< 2.0.0',
        'fixed_version': '2.0.0',
        'plugin_name': 'custom-plugin',
        'discovered_date': datetime.now().strftime('%Y-%m-%d')
    }
    
    cursor.execute('''
        INSERT OR IGNORE INTO vulnerabilities 
        (cve_id, title, description, severity, affected_versions, fixed_version, plugin_name, discovered_date)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
    ''', (
        custom_vuln['cve_id'],
        custom_vuln['title'],
        custom_vuln['description'],
        custom_vuln['severity'],
        custom_vuln['affected_versions'],
        custom_vuln['fixed_version'],
        custom_vuln['plugin_name'],
        custom_vuln['discovered_date']
    ))
    
    conn.commit()
    
    # Vérifier l'ajout
    cursor.execute('SELECT COUNT(*) FROM vulnerabilities WHERE cve_id = ?', (custom_vuln['cve_id'],))
    count = cursor.fetchone()[0]
    
    conn.close()
    
    if count > 0:
        print(f"✅ Vulnérabilité ajoutée: {custom_vuln['cve_id']}")
        print(f"   Titre: {custom_vuln['title']}")
        print(f"   Plugin: {custom_vuln['plugin_name']}")
        print(f"   Sévérité: {custom_vuln['severity']}")
        print(f"   Versions affectées: {custom_vuln['affected_versions']}")
    else:
        print("❌ Erreur lors de l'ajout de la vulnérabilité")
    
    # Tester la détection
    from wp_scanner import Plugin
    test_plugin = Plugin(
        name='custom-plugin',
        version='1.5.0',
        path='wp-content/plugins/custom-plugin'
    )
    
    vulnerabilities = scanner.check_vulnerabilities('6.3.1', [test_plugin], [])
    
    custom_vulns = [v for v in vulnerabilities if v.cve_id == custom_vuln['cve_id']]
    if custom_vulns:
        print(f"✅ Vulnérabilité détectée lors du scan")
        print(f"   Plugin {test_plugin.name} v{test_plugin.version} est vulnérable")
    else:
        print(f"ℹ️  Vulnérabilité non détectée (version {test_plugin.version} non affectée)")
    
    print("\n✅ Exemple d'ajout de vulnérabilité personnalisée terminé")

def main():
    """Fonction principale des exemples"""
    print("🔍 Exemples d'utilisation du Scanner WordPress")
    print("=" * 60)
    print()
    
    # Exécuter tous les exemples
    example_basic_scan()
    example_vulnerability_checking()
    example_security_checks()
    example_report_generation()
    example_batch_scanning()
    example_custom_vulnerability()
    
    print("\n🎉 Tous les exemples ont été exécutés!")
    print("📁 Fichiers générés:")
    print("   - rapport_wordpress.json")
    print("   - rapport_wordpress.html")
    print("   - rapport_batch.json")
    print()
    print("💡 Pour utiliser le scanner en pratique:")
    print("   python wp_scanner.py --url https://votre-site.com --detailed")
    print("   python wp_scanner.py --web  # Interface web")
    print("   python wp_scanner.py --stats  # Statistiques")

if __name__ == "__main__":
    main()