import sys
import json
import re
import socket
import ssl
import ipaddress
import time
import concurrent.futures
from urllib.parse import urlparse, urljoin, urldefrag
from datetime import datetime
from pathlib import Path
from typing import Dict, List, Set, Optional, Any, Tuple
import requests
from bs4 import BeautifulSoup
import dns.resolver
import whois
from rich.console import Console
from rich.table import Table
from rich.progress import Progress, SpinnerColumn, TextColumn, BarColumn
from rich.panel import Panel
from rich.layout import Layout
from rich.live import Live
from rich.text import Text
from rich.columns import Columns
from rich import box
import warnings
warnings.filterwarnings("ignore")

console = Console()

class OSINTWebAnalyzer:
    def __init__(self):
        self.version = "1.0.0"
        self.name = "WebRecon Pro"
        self.session = requests.Session()
        self.session.headers.update({
            'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36'
        })
        self.timeout = 15
        self.max_workers = 3
        self.results = {}
        self.discovered_urls = set()
        self.discovered_emails = set()
        self.discovered_subdomains = set()
        
    def display_banner(self):
        banner = """
╔══════════════════════════════════════════════════════════════╗
║                                                              ║
║      ██╗    ██╗███████╗██████╗ ██████╗ ███████╗ ██████╗     ║
║      ██║    ██║██╔════╝██╔══██╗██╔══██╗██╔════╝██╔═══██╗    ║
║      ██║ █╗ ██║█████╗  ██████╔╝██████╔╝█████╗  ██║   ██║    ║
║      ██║███╗██║██╔══╝  ██╔══██╗██╔══██╗██╔══╝  ██║   ██║    ║
║      ╚███╔███╔╝███████╗██████╔╝██║  ██║███████╗╚██████╔╝    ║
║       ╚══╝╚══╝ ╚══════╝╚═════╝ ╚═╝  ╚═╝╚══════╝ ╚═════╝     ║
║                                                              ║
║                  O S I N T   A N A L Y Z E R                 ║
║                     v1.0.0 • Owner: Xandra                   ║
║                                                              ║
╚══════════════════════════════════════════════════════════════╝
        """
        console.print(Panel.fit(banner, border_style="cyan"))
        
    def normalize_url(self, url: str) -> str:
        url = url.strip()
        if not url:
            return ""
        if not url.startswith(('http://', 'https://')):
            url = 'http://' + url
        parsed = urlparse(url)
        domain = parsed.netloc.lower()
        if domain.startswith('www.'):
            domain = domain[4:]
        return f"{parsed.scheme}://{domain}{parsed.path if parsed.path else '/'}"
    
    def get_domain_from_url(self, url: str) -> str:
        try:
            parsed = urlparse(url)
            domain = parsed.netloc.lower()
            if domain.startswith('www.'):
                domain = domain[4:]
            return domain
        except:
            return ""
    
    def check_response(self, url: str) -> Optional[requests.Response]:
        try:
            response = self.session.get(url, timeout=self.timeout, verify=False, allow_redirects=True)
            return response
        except Exception:
            try:
                if url.startswith('https://'):
                    url = url.replace('https://', 'http://', 1)
                elif url.startswith('http://'):
                    url = url.replace('http://', 'https://', 1)
                response = self.session.get(url, timeout=self.timeout, verify=False, allow_redirects=True)
                return response
            except Exception:
                return None
    
    def extract_emails_from_text(self, text: str) -> Set[str]:
        pattern = r'\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,}\b'
        emails = set(re.findall(pattern, text, re.IGNORECASE))
        filtered_emails = set()
        for email in emails:
            email_lower = email.lower()
            if not email_lower.endswith(('.png', '.jpg', '.jpeg', '.gif', '.css', '.js', '.ico', '.svg')):
                filtered_emails.add(email_lower)
        return filtered_emails
    
    def extract_urls_from_html(self, html: str, base_url: str) -> Set[str]:
        urls = set()
        try:
            soup = BeautifulSoup(html, 'html.parser')
        except:
            return urls
        
        for tag in soup.find_all(['a', 'link', 'script', 'img', 'iframe', 'form']):
            attr = None
            if tag.name == 'a':
                attr = 'href'
            elif tag.name == 'link':
                attr = 'href'
            elif tag.name == 'script':
                attr = 'src'
            elif tag.name == 'img':
                attr = 'src'
            elif tag.name == 'iframe':
                attr = 'src'
            elif tag.name == 'form':
                attr = 'action'
            
            if attr and tag.get(attr):
                url = tag[attr]
                try:
                    if url.startswith(('http://', 'https://', '//')):
                        if url.startswith('//'):
                            url = 'https:' + url
                        clean_url = urldefrag(url).url
                        urls.add(clean_url)
                    elif url.startswith(('/') or url.startswith('./') or url.startswith('../')):
                        joined_url = urljoin(base_url, url)
                        clean_url = urldefrag(joined_url).url
                        urls.add(clean_url)
                except:
                    continue
        
        return urls
    
    def get_page_title(self, html: str) -> str:
        try:
            soup = BeautifulSoup(html, 'html.parser')
            title_tag = soup.find('title')
            if title_tag and title_tag.text:
                return title_tag.text.strip()[:200]
        except:
            pass
        return "No title found"
    
    def get_meta_tags(self, html: str) -> Dict[str, str]:
        meta_tags = {}
        try:
            soup = BeautifulSoup(html, 'html.parser')
            for meta in soup.find_all('meta'):
                name = meta.get('name') or meta.get('property')
                content = meta.get('content', '')
                if name and content:
                    meta_tags[name] = content[:200]
        except:
            pass
        return meta_tags
    
    def get_http_headers_info(self, url: str) -> Dict[str, str]:
        headers_info = {}
        try:
            response = self.session.head(url, timeout=self.timeout, verify=False, allow_redirects=True)
            headers = dict(response.headers)
            
            important_keys = ['server', 'x-powered-by', 'x-content-type-options', 
                            'x-frame-options', 'content-security-policy', 'strict-transport-security',
                            'content-type', 'cache-control', 'x-aspnet-version', 'x-aspnetmvc-version']
            
            for key in important_keys:
                if key in headers:
                    headers_info[key] = headers[key]
        except:
            pass
        return headers_info
    
    def get_dns_records(self, domain: str) -> Dict[str, List]:
        records = {}
        records['A'] = []
        records['AAAA'] = []
        records['MX'] = []
        records['NS'] = []
        records['TXT'] = []
        records['CNAME'] = []
        records['IP'] = []
        
        try:
            resolver = dns.resolver.Resolver()
            resolver.nameservers = ['8.8.8.8', '8.8.4.4', '1.1.1.1', '9.9.9.9']
            resolver.timeout = 5
            resolver.lifetime = 5
            
            try:
                answers = resolver.resolve(domain, 'A')
                records['A'] = [str(rdata) for rdata in answers]
            except:
                pass
            
            try:
                answers = resolver.resolve(domain, 'AAAA')
                records['AAAA'] = [str(rdata) for rdata in answers]
            except:
                pass
            
            try:
                answers = resolver.resolve(domain, 'MX')
                records['MX'] = [str(rdata) for rdata in answers]
            except:
                pass
            
            try:
                answers = resolver.resolve(domain, 'NS')
                records['NS'] = [str(rdata) for rdata in answers]
            except:
                pass
            
            try:
                answers = resolver.resolve(domain, 'TXT')
                records['TXT'] = [str(rdata) for rdata in answers]
            except:
                pass
            
            try:
                answers = resolver.resolve(domain, 'CNAME')
                records['CNAME'] = [str(rdata) for rdata in answers]
            except:
                pass
            
            try:
                ip = socket.gethostbyname(domain)
                records['IP'] = [ip]
            except:
                pass
                
        except Exception as e:
            try:
                ip = socket.gethostbyname(domain)
                records['IP'] = [ip]
            except:
                pass
        
        return records
    
    def get_whois_info(self, domain: str) -> Dict[str, Any]:
        whois_info = {
            'registrar': 'N/A',
            'creation_date': 'N/A',
            'expiration_date': 'N/A',
            'name_servers': [],
            'status': 'N/A'
        }
        
        try:
            w = whois.whois(domain)
            
            if w.registrar:
                whois_info['registrar'] = str(w.registrar)[:100]
            
            if w.creation_date:
                if isinstance(w.creation_date, list):
                    whois_info['creation_date'] = str(w.creation_date[0])
                else:
                    whois_info['creation_date'] = str(w.creation_date)
            
            if w.expiration_date:
                if isinstance(w.expiration_date, list):
                    whois_info['expiration_date'] = str(w.expiration_date[0])
                else:
                    whois_info['expiration_date'] = str(w.expiration_date)
            
            if w.name_servers:
                if isinstance(w.name_servers, list):
                    whois_info['name_servers'] = [str(ns)[:50] for ns in w.name_servers[:5]]
                else:
                    whois_info['name_servers'] = [str(w.name_servers)[:50]]
            
            if w.status:
                if isinstance(w.status, list):
                    whois_info['status'] = str(w.status[0])[:50]
                else:
                    whois_info['status'] = str(w.status)[:50]
                    
        except Exception:
            pass
        
        return whois_info
    
    def find_subdomains_dns(self, domain: str) -> Set[str]:
        subdomains = set()
        common_subs = ['www', 'mail', 'ftp', 'admin', 'blog', 'shop', 'api', 
                      'test', 'dev', 'staging', 'mobile', 'app', 'cdn', 'secure',
                      'webmail', 'portal', 'support', 'news', 'forum', 'wiki']
        
        resolved_subdomains = []
        
        for sub in common_subs:
            full_domain = f"{sub}.{domain}"
            try:
                socket.gethostbyname(full_domain)
                resolved_subdomains.append(full_domain)
            except:
                continue
        
        with concurrent.futures.ThreadPoolExecutor(max_workers=min(self.max_workers, len(common_subs))) as executor:
            futures = []
            for sub in common_subs:
                full_domain = f"{sub}.{domain}"
                futures.append(executor.submit(self.try_resolve_subdomain, full_domain))
            
            for future in concurrent.futures.as_completed(futures):
                result = future.result()
                if result:
                    subdomains.add(result)
        
        return subdomains
    
    def try_resolve_subdomain(self, domain: str) -> Optional[str]:
        try:
            socket.gethostbyname(domain)
            return domain
        except:
            return None
    
    def check_robots_txt(self, base_url: str) -> Dict[str, List]:
        robots_info = {'exists': False, 'disallowed_paths': [], 'sitemaps': []}
        
        robots_urls = [
            urljoin(base_url, '/robots.txt'),
            urljoin(base_url, '/Robots.txt'),
            urljoin(base_url, '/ROBOTS.TXT')
        ]
        
        for robots_url in robots_urls:
            response = self.check_response(robots_url)
            if response and response.status_code == 200:
                robots_info['exists'] = True
                try:
                    content = response.text
                    disallowed = []
                    sitemaps = []
                    
                    for line in content.split('\n'):
                        line = line.strip()
                        if not line or line.startswith('#'):
                            continue
                        
                        line_lower = line.lower()
                        if line_lower.startswith('disallow:'):
                            path = line[9:].strip()
                            if path:
                                disallowed.append(urljoin(base_url, path))
                        elif line_lower.startswith('sitemap:'):
                            sitemap_url = line[8:].strip()
                            if sitemap_url:
                                sitemaps.append(sitemap_url)
                    
                    robots_info['disallowed_paths'] = disallowed
                    robots_info['sitemaps'] = sitemaps
                except:
                    pass
                break
        
        return robots_info
    
    def check_sitemap(self, base_url: str) -> Dict[str, Any]:
        sitemap_info = {'exists': False, 'url_count': 0, 'urls': []}
        
        sitemap_urls = [
            urljoin(base_url, '/sitemap.xml'),
            urljoin(base_url, '/sitemap_index.xml'),
            urljoin(base_url, '/sitemap.php'),
            urljoin(base_url, '/sitemap.txt')
        ]
        
        for sitemap_url in sitemap_urls:
            response = self.check_response(sitemap_url)
            if response and response.status_code == 200:
                sitemap_info['exists'] = True
                try:
                    if 'xml' in sitemap_url:
                        soup = BeautifulSoup(response.text, 'lxml-xml')
                        urls = []
                        for loc in soup.find_all(['loc', 'url']):
                            if loc.text:
                                url = loc.text.strip()
                                if url:
                                    urls.append(url)
                        sitemap_info['urls'] = urls[:100]
                        sitemap_info['url_count'] = len(urls)
                    else:
                        lines = response.text.split('\n')
                        urls = [line.strip() for line in lines if line.strip() and line.strip().startswith('http')]
                        sitemap_info['urls'] = urls[:100]
                        sitemap_info['url_count'] = len(urls)
                except:
                    sitemap_info['urls'] = []
                break
        
        return sitemap_info
    
    def detect_technologies(self, html: str, headers: Dict[str, str]) -> Dict[str, List]:
        technologies = {
            'CMS': [],
            'Web Servers': [],
            'Frameworks': [],
            'Frontend Libraries': [],
            'Analytics': [],
            'Other': []
        }
        
        html_lower = html.lower()
        server_header = headers.get('server', '').lower()
        x_powered_by = headers.get('x-powered-by', '').lower()
        
        cms_patterns = {
            'WordPress': ['wp-content', 'wp-includes', 'wordpress', 'wp-json'],
            'Joomla': ['joomla', 'media/jui', 'templates/system'],
            'Drupal': ['drupal', 'sites/all', 'core/assets'],
            'Magento': ['magento', 'skin/frontend'],
            'Shopify': ['shopify', 'cdn.shopify.com'],
            'Wix': ['wix.com', 'static.parastorage.com'],
            'Squarespace': ['squarespace', 'static1.squarespace.com']
        }
        
        for cms, patterns in cms_patterns.items():
            for pattern in patterns:
                if pattern in html_lower:
                    if cms not in technologies['CMS']:
                        technologies['CMS'].append(cms)
                    break
        
        server_patterns = {
            'Apache': ['apache', 'httpd'],
            'Nginx': ['nginx'],
            'IIS': ['microsoft-iis', 'iis'],
            'Cloudflare': ['cloudflare'],
            'LiteSpeed': ['litespeed'],
            'Tomcat': ['tomcat']
        }
        
        for server, patterns in server_patterns.items():
            for pattern in patterns:
                if pattern in server_header or pattern in x_powered_by:
                    if server not in technologies['Web Servers']:
                        technologies['Web Servers'].append(server)
                    break
        
        framework_patterns = {
            'React': ['react', 'react-dom'],
            'Angular': ['angular', 'ng-'],
            'Vue.js': ['vue', 'vue.js'],
            'Django': ['django', 'csrfmiddleware'],
            'Ruby on Rails': ['rails', 'ruby'],
            'Laravel': ['laravel'],
            'Express.js': ['express'],
            'Flask': ['flask'],
            'ASP.NET': ['asp.net', 'aspx']
        }
        
        for framework, patterns in framework_patterns.items():
            for pattern in patterns:
                if pattern in html_lower:
                    if framework not in technologies['Frameworks']:
                        technologies['Frameworks'].append(framework)
                    break
        
        lib_patterns = {
            'jQuery': ['jquery', 'jquery.min.js'],
            'Bootstrap': ['bootstrap', 'bootstrap.min.css'],
            'Font Awesome': ['font-awesome', 'fontawesome'],
            'Google Analytics': ['google-analytics', 'ga.js', 'analytics.js'],
            'GTM': ['gtm.js', 'googletagmanager.com'],
            'Google Fonts': ['fonts.googleapis.com'],
            'Cloudflare': ['cloudflare'],
            'CDNJS': ['cdnjs']
        }
        
        for lib, patterns in lib_patterns.items():
            for pattern in patterns:
                if pattern in html_lower:
                    category = 'Analytics' if 'analytics' in lib.lower() or 'gtm' in lib.lower() else 'Frontend Libraries'
                    if lib not in technologies[category]:
                        technologies[category].append(lib)
                    break
        
        other_patterns = {
            'PHP': ['.php', 'php/', 'x-powered-by: php'],
            'Node.js': ['node.js', 'x-powered-by: express'],
            'Python': ['python', 'django', 'flask'],
            'Ruby': ['ruby', 'rails'],
            'Java': ['jsp', 'servlet', 'java']
        }
        
        for tech, patterns in other_patterns.items():
            for pattern in patterns:
                if pattern in html_lower or pattern in x_powered_by:
                    if tech not in technologies['Other']:
                        technologies['Other'].append(tech)
                    break
        
        return technologies
    
    def find_login_pages(self, urls: Set[str]) -> List[str]:
        login_indicators = ['login', 'signin', 'auth', 'admin', 'dashboard', 'panel', 'account', 'register', 'signup', 'logon']
        login_urls = []
        
        for url in urls:
            url_lower = url.lower()
            for indicator in login_indicators:
                if indicator in url_lower:
                    login_urls.append(url)
                    break
        
        return sorted(login_urls)[:20]
    
    def analyze_website(self, url: str):
        console.clear()
        self.display_banner()
        
        normalized_url = self.normalize_url(url)
        if not normalized_url:
            console.print("[red]Error: Invalid URL provided[/red]")
            return
        
        domain = self.get_domain_from_url(normalized_url)
        if not domain:
            console.print("[red]Error: Could not extract domain from URL[/red]")
            return
        
        console.print(f"\n[bold cyan]Target:[/bold cyan] {normalized_url}")
        console.print(f"[bold cyan]Domain:[/bold cyan] {domain}")
        console.print(f"[bold cyan]Started:[/bold cyan] {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
        console.print("\n" + "─" * 80)
        
        try:
            with Progress(
                SpinnerColumn(),
                TextColumn("[progress.description]{task.description}"),
                BarColumn(),
                TextColumn("[progress.percentage]{task.percentage:>3.0f}%"),
                console=console,
                transient=False
            ) as progress:
                
                task_main = progress.add_task("[cyan]Initializing scan...", total=100)
                
                progress.update(task_main, advance=10, description="[cyan]Connecting to target...")
                main_response = self.check_response(normalized_url)
                
                if not main_response:
                    progress.update(task_main, advance=100, description="[red]Failed to connect")
                    console.print("\n[bold red]Error: Unable to connect to the target website[/bold red]")
                    return
                
                html = main_response.text
                base_url = str(main_response.url)
                progress.update(task_main, advance=20, description="[cyan]Connected successfully")
                
                progress.update(task_main, advance=10, description="[cyan]Extracting page information...")
                page_title = self.get_page_title(html)
                meta_tags = self.get_meta_tags(html)
                
                progress.update(task_main, advance=10, description="[cyan]Analyzing HTTP headers...")
                headers = self.get_http_headers_info(base_url)
                
                progress.update(task_main, advance=10, description="[cyan]Performing DNS lookup...")
                dns_records = self.get_dns_records(domain)
                
                progress.update(task_main, advance=10, description="[cyan]Checking WHOIS...")
                whois_info = self.get_whois_info(domain)
                
                progress.update(task_main, advance=10, description="[cyan]Discovering subdomains...")
                subdomains = self.find_subdomains_dns(domain)
                
                progress.update(task_main, advance=10, description="[cyan]Extracting URLs and emails...")
                urls = self.extract_urls_from_html(html, base_url)
                emails = self.extract_emails_from_text(html)
                
                for url_item in urls:
                    try:
                        item_domain = self.get_domain_from_url(url_item)
                        if item_domain == domain or item_domain.endswith('.' + domain):
                            self.discovered_urls.add(url_item)
                    except:
                        pass
                
                self.discovered_emails.update(emails)
                
                progress.update(task_main, advance=5, description="[cyan]Checking robots.txt...")
                robots_info = self.check_robots_txt(base_url)
                
                progress.update(task_main, advance=5, description="[cyan]Checking sitemap.xml...")
                sitemap_info = self.check_sitemap(base_url)
                
                progress.update(task_main, advance=5, description="[cyan]Detecting technologies...")
                technologies = self.detect_technologies(html, headers)
                
                progress.update(task_main, advance=5, description="[cyan]Finding login pages...")
                login_pages = self.find_login_pages(self.discovered_urls)
                
                progress.update(task_main, advance=5, description="[cyan]Compiling results...")
                
                self.results = {
                    'target_url': normalized_url,
                    'final_url': base_url,
                    'domain': domain,
                    'page_title': page_title,
                    'meta_tags': meta_tags,
                    'http_headers': headers,
                    'dns_records': dns_records,
                    'whois_info': whois_info,
                    'subdomains': list(subdomains),
                    'internal_urls': list(self.discovered_urls)[:200],
                    'external_emails': list(self.discovered_emails),
                    'robots_txt': robots_info,
                    'sitemap': sitemap_info,
                    'technologies': technologies,
                    'login_pages': login_pages,
                    'scan_date': datetime.now().isoformat(),
                    'response_code': main_response.status_code if main_response else 0
                }
                
                progress.update(task_main, advance=100, description="[green]Scan completed!")
        
        except Exception as e:
            console.print(f"\n[bold red]Error during scan: {str(e)}[/bold red]")
            return
        
        self.display_results()
    
    def display_results(self):
        if not self.results:
            console.print("[red]No results to display[/red]")
            return
        
        console.print("\n" + "═" * 80)
        console.print("[bold green]ANALYSIS COMPLETE[/bold green]")
        console.print("═" * 80)
        
        info_table = Table(title="Basic Information", box=box.ROUNDED, show_header=True, header_style="bold magenta")
        info_table.add_column("Property", style="cyan", width=20)
        info_table.add_column("Value", style="white", width=60)
        
        info_table.add_row("Target URL", self.results.get('target_url', 'N/A'))
        info_table.add_row("Final URL", self.results.get('final_url', 'N/A'))
        info_table.add_row("Domain", self.results.get('domain', 'N/A'))
        info_table.add_row("Page Title", self.results.get('page_title', 'N/A')[:100])
        info_table.add_row("Response Code", str(self.results.get('response_code', 'N/A')))
        console.print(info_table)
        
        if self.results.get('meta_tags'):
            meta_table = Table(title="Meta Tags", box=box.SIMPLE, show_header=True, header_style="bold magenta")
            meta_table.add_column("Name", style="cyan", width=25)
            meta_table.add_column("Content", style="white", width=55)
            
            for name, content in list(self.results['meta_tags'].items())[:8]:
                display_content = content[:70] + "..." if len(content) > 70 else content
                meta_table.add_row(name, display_content)
            
            console.print(meta_table)
        
        if self.results.get('http_headers'):
            headers_table = Table(title="HTTP Headers", box=box.SIMPLE, show_header=True, header_style="bold magenta")
            headers_table.add_column("Header", style="cyan", width=25)
            headers_table.add_column("Value", style="white", width=55)
            
            for header, value in self.results['http_headers'].items():
                headers_table.add_row(header, value[:80])
            
            console.print(headers_table)
        
        dns_table = Table(title="DNS Records", box=box.ROUNDED, show_header=True, header_style="bold magenta")
        dns_table.add_column("Record Type", style="cyan", width=12)
        dns_table.add_column("Values", style="white", width=68)
        
        dns_data = self.results.get('dns_records', {})
        for record_type in ['A', 'AAAA', 'MX', 'NS', 'TXT', 'CNAME', 'IP']:
            values = dns_data.get(record_type, [])
            if values:
                display_values = ", ".join(str(v) for v in values[:3])
                if len(values) > 3:
                    display_values += f" ... (+{len(values)-3} more)"
                dns_table.add_row(record_type, display_values)
        
        console.print(dns_table)
        
        if self.results.get('whois_info'):
            whois_info = self.results['whois_info']
            if any(v != 'N/A' and v != [] for v in whois_info.values()):
                whois_table = Table(title="WHOIS Information", box=box.SIMPLE, show_header=True, header_style="bold magenta")
                whois_table.add_column("Field", style="cyan", width=20)
                whois_table.add_column("Value", style="white", width=60)
                
                for field in ['registrar', 'creation_date', 'expiration_date', 'status']:
                    value = whois_info.get(field, 'N/A')
                    if value and value != 'N/A':
                        whois_table.add_row(field.replace('_', ' ').title(), str(value))
                
                name_servers = whois_info.get('name_servers', [])
                if name_servers:
                    whois_table.add_row("Name Servers", ", ".join(name_servers[:3]))
                
                console.print(whois_table)
        
        subdomains = self.results.get('subdomains', [])
        if subdomains:
            subdomain_table = Table(title=f"Discovered Subdomains ({len(subdomains)})", box=box.ROUNDED, show_header=True, header_style="bold magenta")
            subdomain_table.add_column("#", style="dim", width=5)
            subdomain_table.add_column("Subdomain", style="cyan", width=75)
            
            for idx, subdomain in enumerate(subdomains[:15], 1):
                subdomain_table.add_row(str(idx), subdomain)
            
            console.print(subdomain_table)
        
        emails = self.results.get('external_emails', [])
        if emails:
            email_table = Table(title=f"Discovered Email Addresses ({len(emails)})", box=box.SIMPLE, show_header=True, header_style="bold magenta")
            email_table.add_column("#", style="dim", width=5)
            email_table.add_column("Email", style="cyan", width=75)
            
            for idx, email in enumerate(emails[:15], 1):
                email_table.add_row(str(idx), email)
            
            console.print(email_table)
        
        urls = self.results.get('internal_urls', [])
        if urls:
            url_table = Table(title=f"Internal URLs Found ({len(urls)})", box=box.SIMPLE, show_header=True, header_style="bold magenta")
            url_table.add_column("#", style="dim", width=5)
            url_table.add_column("URL", style="dim cyan", width=75)
            
            for idx, url in enumerate(urls[:10], 1):
                url_table.add_row(str(idx), url[:80])
            
            console.print(url_table)
        
        tech_data = self.results.get('technologies', {})
        if any(tech_data.values()):
            tech_tables = []
            for category, items in tech_data.items():
                if items:
                    table = Table(title=category, box=box.SIMPLE, show_header=False, width=25)
                    table.add_column("Technology", style="green")
                    for item in items[:8]:
                        table.add_row(item)
                    tech_tables.append(table)
            
            if tech_tables:
                console.print(Columns(tech_tables, equal=False, expand=True))
        
        robots_info = self.results.get('robots_txt', {})
        if robots_info.get('exists'):
            robots_table = Table(title="robots.txt Analysis", box=box.ROUNDED, show_header=True, header_style="bold magenta")
            robots_table.add_column("Type", style="cyan", width=20)
            robots_table.add_column("Details", style="white", width=60)
            
            disallowed = robots_info.get('disallowed_paths', [])
            sitemaps = robots_info.get('sitemaps', [])
            
            if disallowed:
                robots_table.add_row("Disallowed Paths", f"{len(disallowed)} paths found")
            
            if sitemaps:
                robots_table.add_row("Sitemaps", f"{len(sitemaps)} sitemaps found")
            
            console.print(robots_table)
        
        sitemap_info = self.results.get('sitemap', {})
        if sitemap_info.get('exists'):
            sitemap_table = Table(title="sitemap.xml Analysis", box=box.SIMPLE, show_header=True, header_style="bold magenta")
            sitemap_table.add_column("Property", style="cyan", width=20)
            sitemap_table.add_column("Value", style="white", width=60)
            sitemap_table.add_row("Status", "Found")
            sitemap_table.add_row("URL Count", str(sitemap_info.get('url_count', 0)))
            console.print(sitemap_table)
        
        login_pages = self.results.get('login_pages', [])
        if login_pages:
            login_table = Table(title=f"Possible Login/Admin Pages ({len(login_pages)})", box=box.ROUNDED, show_header=True, header_style="bold magenta")
            login_table.add_column("#", style="dim", width=5)
            login_table.add_column("URL", style="yellow", width=75)
            
            for idx, login_url in enumerate(login_pages[:10], 1):
                login_table.add_row(str(idx), login_url[:80])
            
            console.print(login_table)
        
        console.print("\n" + "─" * 80)
        summary_table = Table(box=box.HEAVY, show_header=False)
        summary_table.add_column("Metric", style="bold cyan", width=30)
        summary_table.add_column("Value", style="bold green", width=50)
        
        summary_table.add_row("Target Domain", self.results.get('domain', 'N/A'))
        summary_table.add_row("Subdomains Found", str(len(self.results.get('subdomains', []))))
        summary_table.add_row("Internal URLs", str(len(self.results.get('internal_urls', []))))
        summary_table.add_row("Email Addresses", str(len(self.results.get('external_emails', []))))
        summary_table.add_row("Login Pages", str(len(self.results.get('login_pages', []))))
        summary_table.add_row("Technologies", str(sum(len(v) for v in self.results.get('technologies', {}).values())))
        summary_table.add_row("Scan Duration", "Completed")
        
        console.print(summary_table)
        console.print("─" * 80)
        console.print(f"[dim]{self.name} v{self.version} • {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}[/dim]")
    
    def export_results(self, format_type: str):
        if not self.results:
            console.print("[red]No results to export. Please run an analysis first.[/red]")
            return
        
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        domain = self.results.get('domain', 'target').replace('.', '_')
        
        if format_type == 'json':
            filename = f"webrecon_{domain}_{timestamp}.json"
            try:
                with open(filename, 'w', encoding='utf-8') as f:
                    json.dump(self.results, f, indent=2, default=str, ensure_ascii=False)
                console.print(f"[green]✓ Results exported to {filename}[/green]")
            except Exception as e:
                console.print(f"[red]Error exporting JSON: {str(e)}[/red]")
        
        elif format_type == 'txt':
            filename = f"webrecon_{domain}_{timestamp}.txt"
            try:
                with open(filename, 'w', encoding='utf-8') as f:
                    f.write(f"{'='*60}\n")
                    f.write(f"WebRecon Pro OSINT Report\n")
                    f.write(f"{'='*60}\n\n")
                    
                    f.write(f"Scan Date: {self.results.get('scan_date', 'N/A')}\n")
                    f.write(f"Target URL: {self.results.get('target_url', 'N/A')}\n")
                    f.write(f"Final URL: {self.results.get('final_url', 'N/A')}\n")
                    f.write(f"Domain: {self.results.get('domain', 'N/A')}\n")
                    f.write(f"Page Title: {self.results.get('page_title', 'N/A')}\n")
                    f.write(f"Response Code: {self.results.get('response_code', 'N/A')}\n\n")
                    
                    f.write(f"{'-'*60}\n")
                    f.write(f"SUBDOOMAINS ({len(self.results.get('subdomains', []))})\n")
                    f.write(f"{'-'*60}\n")
                    for sub in self.results.get('subdomains', []):
                        f.write(f"{sub}\n")
                    
                    f.write(f"\n{'-'*60}\n")
                    f.write(f"EMAIL ADDRESSES ({len(self.results.get('external_emails', []))})\n")
                    f.write(f"{'-'*60}\n")
                    for email in self.results.get('external_emails', []):
                        f.write(f"{email}\n")
                    
                    f.write(f"\n{'-'*60}\n")
                    f.write(f"INTERNAL URLS ({len(self.results.get('internal_urls', []))})\n")
                    f.write(f"{'-'*60}\n")
                    for url in self.results.get('internal_urls', [])[:50]:
                        f.write(f"{url}\n")
                    
                    f.write(f"\n{'-'*60}\n")
                    f.write(f"LOGIN PAGES ({len(self.results.get('login_pages', []))})\n")
                    f.write(f"{'-'*60}\n")
                    for login in self.results.get('login_pages', []):
                        f.write(f"{login}\n")
                    
                    f.write(f"\n{'-'*60}\n")
                    f.write(f"TECHNOLOGIES\n")
                    f.write(f"{'-'*60}\n")
                    for category, items in self.results.get('technologies', {}).items():
                        if items:
                            f.write(f"\n{category}:\n")
                            for item in items:
                                f.write(f"  • {item}\n")
                    
                    f.write(f"\n{'-'*60}\n")
                    f.write(f"DNS RECORDS\n")
                    f.write(f"{'-'*60}\n")
                    for rtype, values in self.results.get('dns_records', {}).items():
                        if values:
                            f.write(f"\n{rtype}:\n")
                            for value in values[:5]:
                                f.write(f"  • {value}\n")
                    
                    f.write(f"\n{'='*60}\n")
                    f.write(f"Report generated by {self.name} v{self.version}\n")
                    f.write(f"{'='*60}\n")
                
                console.print(f"[green]✓ Results exported to {filename}[/green]")
            except Exception as e:
                console.print(f"[red]Error exporting TXT: {str(e)}[/red]")
    
    def interactive_menu(self):
        while True:
            console.clear()
            self.display_banner()
            
            menu_table = Table(title="Main Menu", box=box.ROUNDED, show_header=False, width=60)
            menu_table.add_column("Option", style="bold cyan", width=10)
            menu_table.add_column("Description", style="white", width=50)
            
            menu_table.add_row("1", "Analyze Website")
            menu_table.add_row("2", "Export Results (JSON)")
            menu_table.add_row("3", "Export Results (TXT)")
            menu_table.add_row("4", "Clear Results")
            menu_table.add_row("5", "Exit")
            
            console.print(menu_table)
            
            if self.results:
                console.print(f"\n[dim]Current target: {self.results.get('domain', 'None')}[/dim]")
            
            try:
                choice = console.input("\n[bold yellow]Select option (1-5): [/bold yellow]").strip()
                
                if choice == '1':
                    url = console.input("\n[bold cyan]Enter URL or domain: [/bold cyan]").strip()
                    if url:
                        self.discovered_urls.clear()
                        self.discovered_emails.clear()
                        self.discovered_subdomains.clear()
                        self.results.clear()
                        
                        try:
                            self.analyze_website(url)
                        except KeyboardInterrupt:
                            console.print("\n[bold yellow]Scan interrupted by user[/bold yellow]")
                        except Exception as e:
                            console.print(f"\n[red]Error during analysis: {str(e)}[/red]")
                    
                    console.input("\n[dim]Press Enter to continue...[/dim]")
                
                elif choice == '2':
                    self.export_results('json')
                    time.sleep(1)
                
                elif choice == '3':
                    self.export_results('txt')
                    time.sleep(1)
                
                elif choice == '4':
                    self.results.clear()
                    self.discovered_urls.clear()
                    self.discovered_emails.clear()
                    self.discovered_subdomains.clear()
                    console.print("[green]✓ Results cleared[/green]")
                    time.sleep(1)
                
                elif choice == '5':
                    console.print("\n[bold cyan]Thank you for using WebRecon Pro![/bold cyan]")
                    sys.exit(0)
                
                else:
                    console.print("[red]Invalid option. Please try again.[/red]")
                    time.sleep(1)
                    
            except KeyboardInterrupt:
                console.print("\n[bold yellow]Operation cancelled[/bold yellow]")
                time.sleep(1)

def main():
    try:
        analyzer = OSINTWebAnalyzer()
        analyzer.interactive_menu()
    except KeyboardInterrupt:
        console.print("\n\n[bold yellow]Program terminated by user[/bold yellow]")
        sys.exit(0)
    except Exception as e:
        console.print(f"\n[bold red]Critical error: {str(e)}[/bold red]")
        sys.exit(1)

if __name__ == "__main__":
    main()