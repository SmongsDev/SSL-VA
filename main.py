import sys
from datetime import datetime

import click
from rich.console import Console

from core.cert_analyzer import CertAnalyzer
from core.cipher_scanner import CipherScanner
from core.protocol_scanner import ProtocolScanner
from core.vuln_checker import VulnChecker
from report.formatter import ReportFormatter


@click.group()
def cli():
    pass


@cli.command()
@click.argument("host")
@click.option("--port", default=443, show_default=True, type=int, help="대상 포트")
@click.option(
    "--output",
    default="cli",
    show_default=True,
    type=click.Choice(["cli", "json", "html"]),
    help="출력 형식",
)
@click.option("--outfile", default=None, type=click.Path(), help="결과 저장 경로")
def scan(host: str, port: int, output: str, outfile: str):
    console = Console(stderr=True)
    console.print(f"[dim]스캔 시작: {host}:{port}[/dim]")

    try:
        with console.status("[cyan]인증서 분석 중...[/cyan]"):
            cert_results = CertAnalyzer().analyze(host, port)

        with console.status("[cyan]프로토콜 스캔 중...[/cyan]"):
            protocol_results = ProtocolScanner().scan(host, port)

        with console.status("[cyan]암호화 스위트 스캔 중...[/cyan]"):
            cipher_results = CipherScanner().scan(host, port)

        vuln_results = VulnChecker().check(host, port, protocol_results, cipher_results)
    except ConnectionError as e:
        console.print(f"[red]연결 오류: {e}[/red]")
        sys.exit(1)
    except Exception as e:
        console.print(f"[red]스캔 오류: {e}[/red]")
        sys.exit(1)

    results = {
        "host": host,
        "port": port,
        "scan_time": datetime.now().isoformat(),
        "certificate": cert_results,
        "protocols": protocol_results,
        "ciphers": cipher_results,
        "vulnerabilities": vuln_results,
    }

    formatter = ReportFormatter()
    if output == "cli":
        formatted = formatter.format_cli(results)
    elif output == "json":
        formatted = formatter.format_json(results)
    else:
        formatted = formatter.format_html(results)

    if outfile:
        with open(outfile, "w", encoding="utf-8") as f:
            f.write(formatted)
        console.print(f"[green]저장 완료: {outfile}[/green]")
    else:
        print(formatted, end="")


if __name__ == "__main__":
    cli()
