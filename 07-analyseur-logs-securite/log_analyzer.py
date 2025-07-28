#!/usr/bin/env python3
"""
Analyseur de Logs de Sécurité
============================

Outil d'analyse des logs système pour détecter les anomalies de sécurité,
analyser les tentatives d'intrusion et générer des rapports détaillés.

Auteur: Jean Yves (LeZelote)
Date: Mai 2025
Version: 1.0
"""

import os
import re
import json
import csv
import argparse
import smtplib
from datetime import datetime, timedelta
from pathlib import Path
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart
from email.mime.base import MIMEBase
from email import encoders
from collections import defaultdict, Counter
import matplotlib.pyplot as plt
import pandas as pd
import seaborn as sns
from typing import Dict, List, Tuple, Optional

class LogAnalyzer:
    """Analyseur principal des logs de sécurité."""
    
    def __init__(self):
        self.attack_patterns = {
            'sql_injection': [
                r"union\s+select",
                r"1=1|2=2|3=3",
                r"drop\s+table",
                r"insert\s+into",
                r"delete\s+from",
                r"update\s+.*set",
                r"'.*or.*'.*=.*'",
                r"admin'--",
                r"'.*union.*select.*null"
            ],
            'xss': [
                r"<script.*?>.*?</script>",
                r"javascript:",
                r"on\w+\s*=",
                r"<iframe.*?>",
                r"alert\s*\(",
                r"document\.cookie",
                r"eval\s*\("
            ],
            'lfi_rfi': [
                r"\.\./\.\./",
                r"\.\.\\\.\.\\",
                r"etc/passwd",
                r"boot\.ini",
                r"http://.*\?",
                r"file://",
                r"php://input"
            ],
            'brute_force': [
                r"Failed password for .* from .*",
                r"authentication failure",
                r"Invalid user .* from",
                r"Failed login attempt",
                r"Login failed for user"
            ],
            'shell_injection': [
                r";\s*cat\s+",
                r";\s*ls\s+",
                r";\s*wget\s+",
                r";\s*curl\s+",
                r";\s*nc\s+",
                r"`.*`",
                r"\$\(.*\)"
            ],
            'suspicious_agents': [
                r"nikto",
                r"sqlmap",
                r"nmap",
                r"masscan",
                r"dirb",
                r"gobuster",
                r"burpsuite"
            ]
        }
        
        self.log_patterns = {
            'apache': {
                'combined': r'(\S+) \S+ \S+ \[(.*?)\] "(\S+) (.*?) (\S+)" (\d+) (\d+) "(.*?)" "(.*?)"',
                'common': r'(\S+) \S+ \S+ \[(.*?)\] "(\S+) (.*?) (\S+)" (\d+) (\d+)'
            },
            'nginx': {
                'combined': r'(\S+) - \S+ \[(.*?)\] "(\S+) (.*?) (\S+)" (\d+) (\d+) "(.*?)" "(.*?)"'
            },
            'auth': {
                'sshd': r'(\w+\s+\d+\s+\d+:\d+:\d+)\s+(\S+)\s+sshd\[\d+\]:\s+(.*)',
                'sudo': r'(\w+\s+\d+\s+\d+:\d+:\d+)\s+(\S+)\s+sudo:\s+(.*)'
            }
        }
        
        self.suspicious_status_codes = [400, 401, 403, 404, 500, 502, 503]
        self.analysis_results = {
            'attacks_detected': defaultdict(list),
            'suspicious_ips': defaultdict(int),
            'error_analysis': defaultdict(int),
            'top_requests': [],
            'timeline_data': [],
            'geolocation_data': defaultdict(int),
            'user_agents': defaultdict(int)
        }
    
    def parse_log_line(self, line: str, log_type: str = 'apache') -> Optional[Dict]:
        """
        Parse une ligne de log selon le type spécifié.
        
        Args:
            line (str): Ligne de log à analyser
            log_type (str): Type de log (apache, nginx, auth)
        
        Returns:
            dict: Données parsées ou None si échec
        """
        try:
            if log_type in ['apache', 'nginx']:
                pattern = self.log_patterns[log_type]['combined']
                match = re.match(pattern, line)
                if match:
                    groups = match.groups()
                    return {
                        'ip': groups[0],
                        'timestamp': groups[1],
                        'method': groups[2],
                        'url': groups[3],
                        'protocol': groups[4],
                        'status': int(groups[5]),
                        'size': int(groups[6]) if groups[6] != '-' else 0,
                        'referer': groups[7] if len(groups) > 7 else '',
                        'user_agent': groups[8] if len(groups) > 8 else ''
                    }
            
            elif log_type == 'auth':
                for pattern_name, pattern in self.log_patterns['auth'].items():
                    match = re.match(pattern, line)
                    if match:
                        return {
                            'timestamp': match.group(1),
                            'host': match.group(2),
                            'message': match.group(3),
                            'type': pattern_name
                        }
        
        except Exception as e:
            print(f"Erreur parsing ligne: {e}")
        
        return None
    
    def detect_attacks(self, parsed_log: Dict) -> List[str]:
        """
        Détecte les attaques dans une entrée de log parsée.
        
        Args:
            parsed_log (dict): Log parsé
        
        Returns:
            list: Types d'attaques détectées
        """
        detected_attacks = []
        
        if 'url' in parsed_log:
            url = parsed_log['url'].lower()
            
            for attack_type, patterns in self.attack_patterns.items():
                for pattern in patterns:
                    if re.search(pattern, url, re.IGNORECASE):
                        detected_attacks.append(attack_type)
                        break
        
        if 'user_agent' in parsed_log:
            user_agent = parsed_log['user_agent'].lower()
            for pattern in self.attack_patterns['suspicious_agents']:
                if re.search(pattern, user_agent, re.IGNORECASE):
                    detected_attacks.append('tool_scan')
                    break
        
        return list(set(detected_attacks))
    
    def analyze_log_file(self, file_path: str, log_type: str = 'apache') -> Dict:
        """
        Analyse un fichier de log complet.
        
        Args:
            file_path (str): Chemin vers le fichier de log
            log_type (str): Type de log à analyser
        
        Returns:
            dict: Résultats de l'analyse
        """
        print(f"📊 Analyse du fichier: {file_path}")
        
        total_lines = 0
        parsed_lines = 0
        attacks_found = 0
        
        try:
            with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
                for line in f:
                    total_lines += 1
                    line = line.strip()
                    
                    if not line:
                        continue
                    
                    parsed_log = self.parse_log_line(line, log_type)
                    if parsed_log:
                        parsed_lines += 1
                        
                        # Détection d'attaques
                        attacks = self.detect_attacks(parsed_log)
                        if attacks:
                            attacks_found += 1
                            for attack in attacks:
                                self.analysis_results['attacks_detected'][attack].append({
                                    'ip': parsed_log.get('ip', 'unknown'),
                                    'timestamp': parsed_log.get('timestamp', ''),
                                    'url': parsed_log.get('url', ''),
                                    'user_agent': parsed_log.get('user_agent', '')
                                })
                        
                        # Analyse des IPs suspectes
                        if 'ip' in parsed_log:
                            ip = parsed_log['ip']
                            if 'status' in parsed_log and parsed_log['status'] in self.suspicious_status_codes:
                                self.analysis_results['suspicious_ips'][ip] += 1
                        
                        # Analyse des erreurs
                        if 'status' in parsed_log:
                            status = parsed_log['status']
                            if status >= 400:
                                self.analysis_results['error_analysis'][status] += 1
                        
                        # Collecte des User-Agents
                        if 'user_agent' in parsed_log:
                            ua = parsed_log['user_agent']
                            self.analysis_results['user_agents'][ua] += 1
                        
                        # Données de timeline
                        if 'timestamp' in parsed_log:
                            self.analysis_results['timeline_data'].append({
                                'timestamp': parsed_log['timestamp'],
                                'ip': parsed_log.get('ip', ''),
                                'status': parsed_log.get('status', 0)
                            })
        
        except FileNotFoundError:
            raise FileNotFoundError(f"Fichier de log non trouvé: {file_path}")
        except Exception as e:
            raise Exception(f"Erreur lors de l'analyse: {e}")
        
        return {
            'total_lines': total_lines,
            'parsed_lines': parsed_lines,
            'attacks_found': attacks_found,
            'analysis_complete': True
        }
    
    def generate_report(self, output_format: str = 'html', output_file: str = None) -> str:
        """
        Génère un rapport d'analyse.
        
        Args:
            output_format (str): Format du rapport (html, json, csv)
            output_file (str): Fichier de sortie
        
        Returns:
            str: Contenu du rapport
        """
        if output_format == 'html':
            return self._generate_html_report(output_file)
        elif output_format == 'json':
            return self._generate_json_report(output_file)
        elif output_format == 'csv':
            return self._generate_csv_report(output_file)
        else:
            return self._generate_text_report(output_file)
    
    def _generate_html_report(self, output_file: str = None) -> str:
        """Génère un rapport HTML."""
        total_attacks = sum(len(attacks) for attacks in self.analysis_results['attacks_detected'].values())
        total_suspicious_ips = len(self.analysis_results['suspicious_ips'])
        
        html_content = f"""
<!DOCTYPE html>
<html lang="fr">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Rapport d'Analyse de Logs de Sécurité</title>
    <style>
        body {{ font-family: Arial, sans-serif; margin: 20px; background: #f5f5f5; }}
        .container {{ max-width: 1200px; margin: 0 auto; background: white; padding: 20px; border-radius: 10px; box-shadow: 0 2px 10px rgba(0,0,0,0.1); }}
        .header {{ background: linear-gradient(135deg, #c0392b 0%, #e74c3c 100%); color: white; padding: 30px; border-radius: 10px; margin-bottom: 30px; }}
        .stats {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(200px, 1fr)); gap: 20px; margin: 30px 0; }}
        .stat {{ background: #ecf0f1; padding: 20px; border-radius: 10px; text-align: center; }}
        .stat-value {{ font-size: 36px; font-weight: bold; margin-bottom: 10px; }}
        .stat-label {{ font-size: 14px; color: #7f8c8d; }}
        .attacks {{ color: #e74c3c; }}
        .suspicious {{ color: #f39c12; }}
        .errors {{ color: #c0392b; }}
        .clean {{ color: #27ae60; }}
        .section {{ margin: 30px 0; }}
        .section-title {{ font-size: 24px; color: #2c3e50; margin-bottom: 15px; border-bottom: 2px solid #3498db; padding-bottom: 5px; }}
        .attack-list {{ background: #fff5f5; border-left: 4px solid #e74c3c; padding: 15px; margin: 10px 0; }}
        .ip-list {{ background: #fffbf0; border-left: 4px solid #f39c12; padding: 15px; margin: 10px 0; }}
        .table {{ width: 100%; border-collapse: collapse; margin: 10px 0; }}
        .table th, .table td {{ border: 1px solid #ddd; padding: 8px; text-align: left; }}
        .table th {{ background-color: #f2f2f2; }}
    </style>
</head>
<body>
    <div class="container">
        <div class="header">
            <h1>🛡️ Rapport d'Analyse de Logs de Sécurité</h1>
            <p>Généré le: {datetime.now().strftime('%d/%m/%Y à %H:%M:%S')}</p>
        </div>
        
        <div class="stats">
            <div class="stat">
                <div class="stat-value attacks">{total_attacks}</div>
                <div class="stat-label">Attaques détectées</div>
            </div>
            <div class="stat">
                <div class="stat-value suspicious">{total_suspicious_ips}</div>
                <div class="stat-label">IPs suspectes</div>
            </div>
            <div class="stat">
                <div class="stat-value errors">{sum(self.analysis_results['error_analysis'].values())}</div>
                <div class="stat-label">Erreurs HTTP</div>
            </div>
            <div class="stat">
                <div class="stat-value">{len(self.analysis_results['user_agents'])}</div>
                <div class="stat-label">User-Agents uniques</div>
            </div>
        </div>
        
        <div class="section">
            <h2 class="section-title">🚨 Attaques Détectées</h2>
"""
        
        if self.analysis_results['attacks_detected']:
            for attack_type, attacks in self.analysis_results['attacks_detected'].items():
                html_content += f"""
            <div class="attack-list">
                <h3>🔴 {attack_type.replace('_', ' ').title()} ({len(attacks)} tentatives)</h3>
                <table class="table">
                    <tr><th>IP Source</th><th>Timestamp</th><th>URL/Message</th></tr>
"""
                for attack in attacks[:10]:  # Limiter à 10 entrées par type
                    html_content += f"""
                    <tr>
                        <td>{attack['ip']}</td>
                        <td>{attack['timestamp']}</td>
                        <td>{attack['url'][:100]}...</td>
                    </tr>
"""
                html_content += "</table></div>"
        else:
            html_content += '<p>✅ Aucune attaque détectée dans les logs analysés.</p>'
        
        html_content += """
        </div>
        
        <div class="section">
            <h2 class="section-title">⚠️ IPs Suspectes</h2>
"""
        
        if self.analysis_results['suspicious_ips']:
            html_content += '<div class="ip-list"><table class="table"><tr><th>Adresse IP</th><th>Tentatives suspectes</th></tr>'
            for ip, count in sorted(self.analysis_results['suspicious_ips'].items(), key=lambda x: x[1], reverse=True)[:20]:
                html_content += f'<tr><td>{ip}</td><td>{count}</td></tr>'
            html_content += '</table></div>'
        else:
            html_content += '<p>✅ Aucune IP suspecte identifiée.</p>'
        
        html_content += """
        </div>
        
        <div class="section">
            <h2 class="section-title">📊 Analyse des Erreurs HTTP</h2>
            <table class="table">
                <tr><th>Code d'erreur</th><th>Occurrences</th><th>Description</th></tr>
"""
        
        error_descriptions = {
            400: "Bad Request",
            401: "Unauthorized", 
            403: "Forbidden",
            404: "Not Found",
            500: "Internal Server Error",
            502: "Bad Gateway",
            503: "Service Unavailable"
        }
        
        for status, count in sorted(self.analysis_results['error_analysis'].items()):
            desc = error_descriptions.get(status, "Autre erreur")
            html_content += f'<tr><td>{status}</td><td>{count}</td><td>{desc}</td></tr>'
        
        html_content += """
            </table>
        </div>
        
        <div class="section">
            <h2 class="section-title">🤖 Top User-Agents</h2>
            <table class="table">
                <tr><th>User-Agent</th><th>Occurrences</th></tr>
"""
        
        for ua, count in sorted(self.analysis_results['user_agents'].items(), key=lambda x: x[1], reverse=True)[:10]:
            html_content += f'<tr><td>{ua[:80]}...</td><td>{count}</td></tr>'
        
        html_content += """
            </table>
        </div>
        
        <div class="section">
            <h2 class="section-title">📈 Recommandations</h2>
            <ul>
"""
        
        recommendations = []
        if total_attacks > 0:
            recommendations.append("🔴 Des attaques ont été détectées. Vérifiez les règles de firewall et WAF.")
        if total_suspicious_ips > 10:
            recommendations.append("🟠 Nombreuses IPs suspectes. Considérez le blocage des IPs récurrentes.")
        if self.analysis_results['error_analysis'].get(404, 0) > 100:
            recommendations.append("🟡 Beaucoup d'erreurs 404. Vérifiez les tentatives de scan de répertoires.")
        if not recommendations:
            recommendations.append("✅ Aucune anomalie majeure détectée dans les logs analysés.")
        
        for rec in recommendations:
            html_content += f'<li>{rec}</li>'
        
        html_content += """
            </ul>
        </div>
    </div>
</body>
</html>
"""
        
        if output_file:
            with open(output_file, 'w', encoding='utf-8') as f:
                f.write(html_content)
            print(f"📄 Rapport HTML sauvegardé: {output_file}")
        
        return html_content
    
    def _generate_json_report(self, output_file: str = None) -> str:
        """Génère un rapport JSON."""
        report_data = {
            'timestamp': datetime.now().isoformat(),
            'summary': {
                'total_attacks': sum(len(attacks) for attacks in self.analysis_results['attacks_detected'].values()),
                'suspicious_ips_count': len(self.analysis_results['suspicious_ips']),
                'total_errors': sum(self.analysis_results['error_analysis'].values()),
                'unique_user_agents': len(self.analysis_results['user_agents'])
            },
            'attacks_detected': dict(self.analysis_results['attacks_detected']),
            'suspicious_ips': dict(self.analysis_results['suspicious_ips']),
            'error_analysis': dict(self.analysis_results['error_analysis']),
            'top_user_agents': dict(sorted(self.analysis_results['user_agents'].items(), 
                                         key=lambda x: x[1], reverse=True)[:20])
        }
        
        json_content = json.dumps(report_data, indent=2, ensure_ascii=False, default=str)
        
        if output_file:
            with open(output_file, 'w', encoding='utf-8') as f:
                f.write(json_content)
            print(f"📄 Rapport JSON sauvegardé: {output_file}")
        
        return json_content
    
    def _generate_csv_report(self, output_file: str = None) -> str:
        """Génère un rapport CSV des attaques."""
        if not output_file:
            output_file = 'security_log_analysis.csv'
        
        with open(output_file, 'w', newline='', encoding='utf-8') as csvfile:
            fieldnames = ['attack_type', 'ip_address', 'timestamp', 'url', 'user_agent']
            writer = csv.DictWriter(csvfile, fieldnames=fieldnames)
            
            writer.writeheader()
            for attack_type, attacks in self.analysis_results['attacks_detected'].items():
                for attack in attacks:
                    writer.writerow({
                        'attack_type': attack_type,
                        'ip_address': attack['ip'],
                        'timestamp': attack['timestamp'],
                        'url': attack['url'],
                        'user_agent': attack['user_agent']
                    })
        
        print(f"📄 Rapport CSV sauvegardé: {output_file}")
        return f"Rapport CSV généré: {output_file}"
    
    def create_visualizations(self, output_dir: str = 'visualizations'):
        """
        Crée des visualisations des données d'analyse.
        
        Args:
            output_dir (str): Répertoire de sortie pour les graphiques
        """
        os.makedirs(output_dir, exist_ok=True)
        
        # Style des graphiques
        plt.style.use('seaborn-v0_8')
        sns.set_palette("husl")
        
        # Graphique 1: Types d'attaques
        if self.analysis_results['attacks_detected']:
            attack_counts = {k: len(v) for k, v in self.analysis_results['attacks_detected'].items()}
            
            plt.figure(figsize=(12, 6))
            attacks_df = pd.DataFrame(list(attack_counts.items()), columns=['Type', 'Count'])
            sns.barplot(data=attacks_df, x='Type', y='Count')
            plt.title('🚨 Distribution des Types d\'Attaques Détectées')
            plt.xticks(rotation=45)
            plt.tight_layout()
            plt.savefig(f'{output_dir}/attacks_distribution.png', dpi=300, bbox_inches='tight')
            plt.close()
        
        # Graphique 2: Top IPs suspectes
        if self.analysis_results['suspicious_ips']:
            top_ips = dict(sorted(self.analysis_results['suspicious_ips'].items(), 
                                key=lambda x: x[1], reverse=True)[:15])
            
            plt.figure(figsize=(12, 8))
            ips_df = pd.DataFrame(list(top_ips.items()), columns=['IP', 'Suspicious_Requests'])
            sns.barplot(data=ips_df, x='Suspicious_Requests', y='IP', orient='h')
            plt.title('⚠️ Top 15 des IPs Suspectes')
            plt.tight_layout()
            plt.savefig(f'{output_dir}/suspicious_ips.png', dpi=300, bbox_inches='tight')
            plt.close()
        
        # Graphique 3: Erreurs HTTP
        if self.analysis_results['error_analysis']:
            plt.figure(figsize=(10, 6))
            errors_df = pd.DataFrame(list(self.analysis_results['error_analysis'].items()), 
                                   columns=['Status_Code', 'Count'])
            sns.barplot(data=errors_df, x='Status_Code', y='Count')
            plt.title('📊 Distribution des Codes d\'Erreur HTTP')
            plt.tight_layout()
            plt.savefig(f'{output_dir}/error_codes.png', dpi=300, bbox_inches='tight')
            plt.close()
        
        print(f"📈 Visualisations sauvegardées dans: {output_dir}/")
    
    def send_alert_email(self, email_config: Dict, threshold: int = 10):
        """
        Envoie une alerte par email si des attaques sont détectées.
        
        Args:
            email_config (dict): Configuration email (smtp_server, port, username, password, to_email)
            threshold (int): Seuil d'attaques pour déclencher l'alerte
        """
        total_attacks = sum(len(attacks) for attacks in self.analysis_results['attacks_detected'].values())
        
        if total_attacks < threshold:
            print(f"ℹ️ Nombre d'attaques ({total_attacks}) sous le seuil ({threshold}). Pas d'alerte envoyée.")
            return
        
        try:
            msg = MIMEMultipart()
            msg['From'] = email_config['username']
            msg['To'] = email_config['to_email']
            msg['Subject'] = f"🚨 ALERTE SÉCURITÉ - {total_attacks} attaques détectées"
            
            body = f"""
Alerte de sécurité générée automatiquement.

RÉSUMÉ:
- Attaques détectées: {total_attacks}
- IPs suspectes: {len(self.analysis_results['suspicious_ips'])}
- Erreurs HTTP: {sum(self.analysis_results['error_analysis'].values())}

TYPES D'ATTAQUES:
"""
            
            for attack_type, attacks in self.analysis_results['attacks_detected'].items():
                body += f"- {attack_type.replace('_', ' ').title()}: {len(attacks)} tentatives\n"
            
            body += f"""

Consultez le rapport détaillé pour plus d'informations.

Généré le: {datetime.now().strftime('%d/%m/%Y à %H:%M:%S')}
"""
            
            msg.attach(MIMEText(body, 'plain'))
            
            # Connexion SMTP et envoi
            server = smtplib.SMTP(email_config['smtp_server'], email_config['port'])
            server.starttls()
            server.login(email_config['username'], email_config['password'])
            server.send_message(msg)
            server.quit()
            
            print(f"📧 Alerte envoyée à: {email_config['to_email']}")
            
        except Exception as e:
            print(f"❌ Erreur envoi email: {e}")


def main():
    """Fonction principale avec CLI."""
    parser = argparse.ArgumentParser(
        description="Analyseur de Logs de Sécurité",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Exemples d'utilisation:
  python log_analyzer.py -f /var/log/apache2/access.log
  python log_analyzer.py -f /var/log/nginx/access.log -t nginx
  python log_analyzer.py -f access.log --format html --output rapport.html
  python log_analyzer.py -f access.log --visualizations --email-alert
        """
    )
    
    parser.add_argument('-f', '--file', required=True, help='Fichier de log à analyser')
    parser.add_argument('-t', '--type', choices=['apache', 'nginx', 'auth'], 
                       default='apache', help='Type de log (défaut: apache)')
    parser.add_argument('--format', choices=['html', 'json', 'csv', 'text'], 
                       default='html', help='Format du rapport')
    parser.add_argument('-o', '--output', help='Fichier de sortie')
    parser.add_argument('--visualizations', action='store_true', 
                       help='Générer des graphiques')
    parser.add_argument('--email-alert', action='store_true', 
                       help='Envoyer une alerte email')
    parser.add_argument('--email-config', help='Fichier de configuration email (JSON)')
    parser.add_argument('--threshold', type=int, default=10, 
                       help='Seuil d\'attaques pour alerte email')
    
    args = parser.parse_args()
    
    print("🛡️ Analyseur de Logs de Sécurité v1.0")
    print("=" * 60)
    
    # Vérifier que le fichier existe
    if not os.path.exists(args.file):
        print(f"❌ Fichier non trouvé: {args.file}")
        return
    
    # Initialiser l'analyseur
    analyzer = LogAnalyzer()
    
    try:
        # Analyser le fichier
        print(f"🔍 Analyse du fichier: {args.file}")
        results = analyzer.analyze_log_file(args.file, args.type)
        
        print(f"✅ Analyse terminée:")
        print(f"  - Lignes traitées: {results['parsed_lines']}/{results['total_lines']}")
        print(f"  - Attaques détectées: {results['attacks_found']}")
        
        # Générer le rapport
        output_file = args.output
        if not output_file:
            timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
            extensions = {'html': '.html', 'json': '.json', 'csv': '.csv', 'text': '.txt'}
            output_file = f"security_analysis_{timestamp}{extensions.get(args.format, '.txt')}"
        
        print(f"📊 Génération du rapport {args.format.upper()}...")
        analyzer.generate_report(args.format, output_file)
        
        # Créer les visualisations si demandées
        if args.visualizations:
            print("📈 Création des visualisations...")
            analyzer.create_visualizations()
        
        # Envoyer l'alerte email si demandée
        if args.email_alert and args.email_config:
            if os.path.exists(args.email_config):
                with open(args.email_config, 'r') as f:
                    email_config = json.load(f)
                print("📧 Envoi de l'alerte email...")
                analyzer.send_alert_email(email_config, args.threshold)
            else:
                print(f"❌ Fichier de configuration email non trouvé: {args.email_config}")
        
        print("🎉 Analyse de sécurité terminée avec succès!")
        
    except Exception as e:
        print(f"❌ Erreur lors de l'analyse: {e}")


if __name__ == "__main__":
    main()
