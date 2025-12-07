#!/usr/bin/env python3
"""
Security Log Analysis Tool
Josiah Leaman - Liberty University
CSCN-461 
"""

import re
import argparse
from collections import defaultdict, Counter
from datetime import datetime

class LogAnalyzer:
    def __init__(self, log_file, output_file="security_report.txt"):
        self.log_file = log_file
        self.output_file = output_file
        
        # Lists to store different types of events we find
        self.failed_logins = []
        self.successful_logins = []
        
        # Dictionaries to track attempts by IP and username
        self.ip_attempts = defaultdict(list)  
        self.user_attempts = defaultdict(list)
        
        # Regex patterns to match log lines
        # Spent way too long getting these patterns right
        self.patterns = {
            'failed_ssh': re.compile(r'Failed password for (?:invalid user )?(\S+) from (\S+) port (\d+)'),
            'accepted_ssh': re.compile(r'Accepted password for (\S+) from (\S+) port (\d+)'),
            'invalid_user': re.compile(r'Invalid user (\S+) from (\S+)'),
            'timestamp': re.compile(r'(\w{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})'),
        }
    
    def parse_logs(self):
        print(f"[*] Analyzing log file: {self.log_file}")
        
        try:
            with open(self.log_file, 'r', encoding='utf-8', errors='ignore') as f:
                for line in f:
                    self._parse_line(line)  # Check each line for security events
        except FileNotFoundError:
            print(f"[!] Error: Log file '{self.log_file}' not found")
            return False
        print(f"[+] Found {len(self.failed_logins)} failed login attempts")
        print(f"[+] Found {len(self.successful_logins)} successful logins")
        return True
    
    def _parse_line(self, line):
        # First, grab the timestamp if it exists
        timestamp_match = self.patterns['timestamp'].search(line)
        timestamp = timestamp_match.group(1) if timestamp_match else "Unknown"
        
        # Check if this line is a failed SSH login attempt
        failed_match = self.patterns['failed_ssh'].search(line)
        if failed_match:
            username, ip, port = failed_match.groups()
            event = {
                'timestamp': timestamp,
                'username': username,
                'ip': ip,
                'port': port,
                'type': 'failed_login'
            }
            self.failed_logins.append(event)
            self.ip_attempts[ip].append(event)
            self.user_attempts[username].append(event)
            return
        
        # Check for successful logins
        accepted_match = self.patterns['accepted_ssh'].search(line)
        if accepted_match:
            username, ip, port = accepted_match.groups()
            event = {
                'timestamp': timestamp,
                'username': username,
                'ip': ip,
                'port': port,
                'type': 'successful_login'
            }
            self.successful_logins.append(event)
            return
        
        # Check for invalid username attempts (attacker trying to guess usernames)
        invalid_match = self.patterns['invalid_user'].search(line)
        if invalid_match:
            username, ip = invalid_match.groups()
            event = {
                'timestamp': timestamp,
                'username': username,
                'ip': ip,
                'type': 'invalid_user'
            }
            self.failed_logins.append(event)
            self.ip_attempts[ip].append(event)
    
    def detect_brute_force(self, threshold=5):
        """
        Find IPs that made lots of failed login attempts
        Default threshold is 5 attempts - anything more is suspicious
        This is basically what Fail2Ban does
        """
        print("\n[*] Analyzing for brute force patterns...")
        
        brute_force_ips = []
        
        # Go through each IP and count how many failed attempts it made
        for ip, attempts in self.ip_attempts.items():
            if len(attempts) >= threshold:
                # This IP looks suspicious!
                brute_force_ips.append({
                    'ip': ip,
                    'attempts': len(attempts),
                    'usernames': list(set([a['username'] for a in attempts])),  # Unique usernames tried
                    'first_seen': attempts[0]['timestamp'],
                    'last_seen': attempts[-1]['timestamp']
                })
        
        # Sort by most attempts first
        brute_force_ips.sort(key=lambda x: x['attempts'], reverse=True)
        
        if brute_force_ips:
            print(f"[!] ALERT: Detected {len(brute_force_ips)} potential brute force sources")
        else:
            print("[+] No obvious brute force patterns detected")
            
        return brute_force_ips
    
    def get_top_attackers(self, top_n=10):
        """Get the IPs with the most failed login attempts"""
        ip_counts = Counter({ip: len(attempts) for ip, attempts in self.ip_attempts.items()})
        return ip_counts.most_common(top_n)
    
    def get_targeted_accounts(self, top_n=10):
        """Get the usernames that were targeted most"""
        user_counts = Counter({user: len(attempts) for user, attempts in self.user_attempts.items()})
        return user_counts.most_common(top_n)
    
    def generate_firewall_rules(self, threshold=10):
        """
        Create iptables commands to block bad IPs
        Only blocks IPs with lots of attempts (default 10+)
        """
        print("\n[*] Generating recommended firewall rules...")
        
        rules = []
        for ip, attempts in self.ip_attempts.items():
            if len(attempts) >= threshold:
                
                rules.append(f"iptables -A INPUT -s {ip} -j DROP")
        
        return rules
    
    def generate_report(self):
        """
        Create a detailed security report with all our findings
        Writes to a text file that's easy to read
        """
        print(f"\n[*] Generating security report: {self.output_file}")
        
        
        brute_force_ips = self.detect_brute_force()
        top_attackers = self.get_top_attackers()
        targeted_accounts = self.get_targeted_accounts()
        firewall_rules = self.generate_firewall_rules()
        
        # Writes the report
        with open(self.output_file, 'w') as f:
            # Header
            f.write("="*80 + "\n")
            f.write("SECURITY LOG ANALYSIS REPORT\n")
            f.write("="*80 + "\n")
            f.write(f"Report Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")
            f.write(f"Log File Analyzed: {self.log_file}\n")
            f.write("="*80 + "\n\n")
            
            # Basic statistics
            f.write("SUMMARY STATISTICS\n")
            f.write("-"*80 + "\n")
            f.write(f"Total Failed Login Attempts: {len(self.failed_logins)}\n")
            f.write(f"Total Successful Logins: {len(self.successful_logins)}\n")
            f.write(f"Unique IP Addresses: {len(self.ip_attempts)}\n")
            f.write(f"Unique Usernames Targeted: {len(self.user_attempts)}\n")
            f.write("\n")
            
            # Brute force detection results
            f.write("BRUTE FORCE ATTACK DETECTION\n")
            f.write("-"*80 + "\n")
            if brute_force_ips:
                f.write(f"ALERT: {len(brute_force_ips)} potential brute force sources detected!\n\n")
                # Show top 10 worst offenders
                for i, attack in enumerate(brute_force_ips[:10], 1):
                    f.write(f"{i}. IP Address: {attack['ip']}\n")
                    f.write(f"   Attempts: {attack['attempts']}\n")
                    f.write(f"   Targeted Users: {', '.join(attack['usernames'][:5])}\n")
                    f.write(f"   Time Range: {attack['first_seen']} to {attack['last_seen']}\n\n")
            else:
                f.write("No obvious brute force patterns detected.\n\n")
            
            
            f.write("TOP 10 ATTACKING IP ADDRESSES\n")
            f.write("-"*80 + "\n")
            for i, (ip, count) in enumerate(top_attackers, 1):
                f.write(f"{i}. {ip}: {count} failed attempts\n")
            f.write("\n")
            
            
            f.write("TOP 10 TARGETED USER ACCOUNTS\n")
            f.write("-"*80 + "\n")
            for i, (user, count) in enumerate(targeted_accounts, 1):
                f.write(f"{i}. {user}: {count} failed attempts\n")
            f.write("\n")
            
            # Firewall rules to block the attackers
            f.write("RECOMMENDED FIREWALL RULES\n")
            f.write("-"*80 + "\n")
            if firewall_rules:
                f.write(f"Block {len(firewall_rules)} IP addresses with 10+ failed attempts:\n\n")
                for rule in firewall_rules[:20]:  # Only show first 20 so that the file is manageable
                    f.write(f"{rule}\n")
            else:
                f.write("No firewall rules needed at this time.\n")
            
            f.write("\n" + "="*80 + "\n")
            f.write("END OF REPORT\n")
            f.write("="*80 + "\n")
        
        print(f"[+] Report saved to: {self.output_file}")
        
        # Print quick summary to the console
        print("\n" + "="*80)
        print("ANALYSIS SUMMARY")
        print("="*80)
        print(f"Failed Logins: {len(self.failed_logins)}")
        print(f"Successful Logins: {len(self.successful_logins)}")
        print(f"Potential Brute Force Sources: {len(brute_force_ips)}")
        print(f"Recommended Blocks: {len(firewall_rules)}")
        print("="*80 + "\n")

def main():
    """Main function - parse command line args and run the analysis"""
    parser = argparse.ArgumentParser(
        description="Security Log Analysis Tool - Find threats in auth logs"
    )
    parser.add_argument("logfile", help="Path to log file (e.g., /var/log/auth.log)")
    parser.add_argument("-o", "--output", default="security_report.txt", 
                       help="Output file for report")
    parser.add_argument("-t", "--threshold", type=int, default=5,
                       help="Brute force detection threshold (default: 5 attempts)")
    
    args = parser.parse_args()

    analyzer = LogAnalyzer(args.logfile, args.output)
    
    # Parse the log file
    if not analyzer.parse_logs():
        return  # Exit if file not found
    
    # Generates the security report
    analyzer.generate_report()

if __name__ == "__main__":
    main()