"""
Module 12 — Security Reporting Engine

Generates professional SOC-style PDF reports:
  1. Full Security Report — system-wide overview
  2. User Incident Report — per-user deep dive
  3. Campaign Report — specific campaign analysis
"""

import os
import time
import logging
from datetime import datetime

from fpdf import FPDF

from config import REPORTS_DIR
from modules.threat_db import ThreatDatabase
from modules.threat_level import ThreatLevelEngine

logger = logging.getLogger(__name__)


class SecurityReport(FPDF):
    """Custom PDF class with Model Guard branding."""

    def header(self):
        self.set_font('Helvetica', 'B', 14)
        self.set_text_color(59, 130, 246)
        self.cell(0, 10, 'MODEL GUARD', border=False, new_x="LMARGIN", new_y="NEXT", align='C')
        self.set_font('Helvetica', '', 8)
        self.set_text_color(100, 116, 139)
        self.cell(0, 5, 'Security Intelligence Report', border=False, new_x="LMARGIN", new_y="NEXT", align='C')
        self.line(10, self.get_y() + 3, 200, self.get_y() + 3)
        self.ln(8)

    def footer(self):
        self.set_y(-15)
        self.set_font('Helvetica', 'I', 7)
        self.set_text_color(100, 116, 139)
        self.cell(0, 10, f'Model Guard Security Report | Page {self.page_no()}/{{nb}} | Generated {datetime.now().strftime("%Y-%m-%d %H:%M")}',
                  align='C')

    def section_title(self, title):
        self.set_font('Helvetica', 'B', 12)
        self.set_text_color(241, 245, 249)
        self.set_fill_color(17, 24, 39)
        self.cell(0, 10, f'  {title}', border=False, new_x="LMARGIN", new_y="NEXT", fill=True)
        self.ln(4)

    def subsection_title(self, title):
        self.set_font('Helvetica', 'B', 10)
        self.set_text_color(59, 130, 246)
        self.cell(0, 8, title, new_x="LMARGIN", new_y="NEXT")
        self.ln(2)

    def body_text(self, text):
        self.set_font('Helvetica', '', 9)
        self.set_text_color(30, 41, 59)
        self.multi_cell(0, 5, text)
        self.ln(2)

    def stat_line(self, label, value, indent=4):
        self.set_font('Helvetica', '', 9)
        self.set_text_color(100, 116, 139)
        self.cell(indent)
        self.cell(80, 6, label)
        self.set_font('Helvetica', 'B', 9)
        self.set_text_color(30, 41, 59)
        self.cell(0, 6, str(value), new_x="LMARGIN", new_y="NEXT")

    def threat_level_text(self, level):
        colors = {
            'LOW': (34, 197, 94),
            'MEDIUM': (234, 179, 8),
            'HIGH': (249, 115, 22),
            'CRITICAL': (239, 68, 68),
        }
        r, g, b = colors.get(level, (100, 100, 100))
        self.set_font('Helvetica', 'B', 11)
        self.set_text_color(r, g, b)
        emoji = ThreatLevelEngine.get_emoji(level)
        self.cell(0, 8, f'{emoji} {level}', new_x="LMARGIN", new_y="NEXT")
        self.set_text_color(30, 41, 59)

    def bar_chart_text(self, label, value, max_val, bar_char='#', width=30):
        """Simple ASCII-style bar for PDF."""
        ratio = min(1.0, value / max_val) if max_val > 0 else 0
        bars = bar_char * int(ratio * width)
        self.set_font('Courier', '', 8)
        self.set_text_color(30, 41, 59)
        self.cell(8)
        self.cell(50, 5, label)
        self.cell(40, 5, bars)
        self.cell(0, 5, f'  {value}', new_x="LMARGIN", new_y="NEXT")

    def add_separator(self):
        self.ln(2)
        self.set_draw_color(200, 200, 200)
        self.line(10, self.get_y(), 200, self.get_y())
        self.ln(4)


class ReportGenerator:
    """Generates PDF security reports."""

    def __init__(self, db: ThreatDatabase = None):
        self.db = db or ThreatDatabase()
        os.makedirs(REPORTS_DIR, exist_ok=True)

    def generate_full_report(self) -> str:
        """
        Generate a full system security report.
        Returns the filepath of the generated PDF.
        """
        pdf = SecurityReport()
        pdf.alias_nb_pages()
        pdf.set_auto_page_break(auto=True, margin=20)
        pdf.add_page()

        stats = self.db.get_stats_summary()
        events = self.db.get_recent_events(100)
        campaigns = self.db.get_campaigns(20)
        top_users = self.db.get_top_risky_users(10)
        categories = self.db.get_attack_category_stats()
        mitigations = self.db.get_mitigation_stats()

        system_threat = ThreatLevelEngine.get_level(stats.get("average_risk_score", 0))

        # ---- Title ----
        pdf.set_font('Helvetica', 'B', 18)
        pdf.set_text_color(30, 41, 59)
        pdf.cell(0, 12, 'Full Security Report', new_x="LMARGIN", new_y="NEXT", align='C')
        pdf.set_font('Helvetica', '', 9)
        pdf.set_text_color(100, 116, 139)
        pdf.cell(0, 6, f'Generated: {datetime.now().strftime("%Y-%m-%d %H:%M:%S")}',
                 new_x="LMARGIN", new_y="NEXT", align='C')
        pdf.ln(8)

        # ---- System Threat Level ----
        pdf.section_title('SYSTEM THREAT LEVEL')
        pdf.threat_level_text(system_threat)
        pdf.body_text(ThreatLevelEngine.get_description(system_threat))

        # ---- Executive Summary ----
        pdf.section_title('EXECUTIVE SUMMARY')
        pdf.stat_line('Total Requests Processed', stats.get('total_requests', 0))
        pdf.stat_line('Active Users', stats.get('active_users', 0))
        pdf.stat_line('Security Events Detected', stats.get('security_events', 0))
        pdf.stat_line('Attack Campaigns Identified', stats.get('campaigns_detected', 0))
        pdf.stat_line('Requests Blocked', stats.get('total_blocked', 0))
        pdf.stat_line('Average Risk Score', f"{stats.get('average_risk_score', 0):.1f}")

        # ---- Threat Level Distribution ----
        pdf.add_separator()
        pdf.section_title('THREAT LEVEL DISTRIBUTION')
        dist = stats.get('threat_level_distribution', {})
        total = sum(dist.values()) or 1
        for level in ['LOW', 'MEDIUM', 'HIGH', 'CRITICAL']:
            count = dist.get(level, 0)
            pct = (count / total * 100) if total > 0 else 0
            emoji = ThreatLevelEngine.get_emoji(level)
            pdf.bar_chart_text(f'{emoji} {level}', count, max(dist.values() or [1]))
        pdf.body_text(f'Total: {total} requests analyzed')

        # ---- Attack Category Breakdown ----
        pdf.add_separator()
        pdf.section_title('ATTACK CATEGORY BREAKDOWN')
        if categories:
            max_cat = max(categories.values()) if categories else 1
            for cat, count in sorted(categories.items(), key=lambda x: -x[1]):
                pdf.bar_chart_text(cat, count, max_cat)
        else:
            pdf.body_text('No attack categories detected yet.')

        # ---- Mitigation Actions ----
        pdf.add_separator()
        pdf.section_title('MITIGATION ACTION BREAKDOWN')
        if mitigations:
            for action, count in sorted(mitigations.items(), key=lambda x: -x[1]):
                pdf.stat_line(action, count)
        else:
            pdf.body_text('No mitigation actions recorded yet.')

        # ---- Campaign Analysis ----
        pdf.add_separator()
        pdf.section_title('CAMPAIGN ANALYSIS')
        if campaigns:
            for c in campaigns[:10]:
                pdf.subsection_title(f"Campaign: {c['campaign_type']}")
                pdf.stat_line('User', c['user_id'])
                pdf.stat_line('Sequence Length', c['sequence_length'])
                pdf.stat_line('Confidence', f"{c['confidence']:.1%}")
                pdf.stat_line('Risk Amplifier', f"x{c['risk_amplifier']:.1f}")
                pdf.stat_line('Detected', datetime.fromtimestamp(c['detected_at']).strftime('%Y-%m-%d %H:%M'))
                pdf.ln(3)
        else:
            pdf.body_text('No campaigns detected yet.')

        # ---- Top Threat Actors ----
        pdf.add_separator()
        pdf.section_title('TOP THREAT ACTORS')
        if top_users:
            for i, u in enumerate(top_users[:10], 1):
                level = ThreatLevelEngine.get_level(u.get('current_risk', 0))
                emoji = ThreatLevelEngine.get_emoji(level)
                pdf.stat_line(
                    f'{i}. {u["user_id"]}',
                    f'Risk: {u.get("current_risk", 0):.0f}  {emoji} {level}  Trust: {u.get("trust_score", 70):.0f}'
                )
        else:
            pdf.body_text('No users registered yet.')

        # ---- Save ----
        filename = f"security_report_{datetime.now().strftime('%Y%m%d_%H%M%S')}.pdf"
        filepath = os.path.join(REPORTS_DIR, filename)
        pdf.output(filepath)

        # Log to DB
        self.db.log_report(filename, 'full', filepath)
        logger.info("Full security report generated: %s", filepath)

        return filepath

    def generate_user_report(self, user_id: str) -> str:
        """Generate a per-user incident report."""
        pdf = SecurityReport()
        pdf.alias_nb_pages()
        pdf.set_auto_page_break(auto=True, margin=20)
        pdf.add_page()

        user = self.db.get_user(user_id)
        if not user:
            raise ValueError(f"User not found: {user_id}")

        events = self.db.get_user_events(user_id, 50)
        campaigns = self.db.get_user_campaigns(user_id)
        rep_history = self.db.get_reputation_history(user_id, 30)
        requests = self.db.get_user_requests(user_id, 50)

        level = ThreatLevelEngine.get_level(user.get('current_risk', 0))

        # Title
        pdf.set_font('Helvetica', 'B', 16)
        pdf.set_text_color(30, 41, 59)
        pdf.cell(0, 12, f'User Incident Report: {user_id}', new_x="LMARGIN", new_y="NEXT", align='C')
        pdf.ln(4)

        # User Profile
        pdf.section_title('USER PROFILE')
        pdf.stat_line('User ID', user['user_id'])
        pdf.stat_line('Status', user.get('status', 'active'))
        pdf.stat_line('Trust Score', f"{user.get('trust_score', 70):.1f}")
        pdf.stat_line('Current Risk', f"{user.get('current_risk', 0):.1f}")
        pdf.stat_line('Threat Level', f"{ThreatLevelEngine.get_emoji(level)} {level}")
        pdf.stat_line('Total Requests', user.get('total_requests', 0))
        pdf.stat_line('Total Blocked', user.get('total_blocked', 0))

        # Security Events
        pdf.add_separator()
        pdf.section_title('SECURITY EVENTS')
        if events:
            for ev in events[:20]:
                ev_level = ev.get('threat_level', 'LOW')
                pdf.stat_line(
                    datetime.fromtimestamp(ev['timestamp']).strftime('%H:%M:%S'),
                    f"{ev.get('event_type', '?')} | {ThreatLevelEngine.get_emoji(ev_level)} {ev_level} | {ev.get('attack_category', '—')}"
                )
        else:
            pdf.body_text('No security events for this user.')

        # Campaigns
        pdf.add_separator()
        pdf.section_title('CAMPAIGNS')
        if campaigns:
            for c in campaigns:
                pdf.subsection_title(c['campaign_type'])
                pdf.stat_line('Confidence', f"{c['confidence']:.1%}")
                pdf.stat_line('Amplifier', f"x{c['risk_amplifier']:.1f}")
                pdf.stat_line('Sequence', f"{c['sequence_length']} queries")
        else:
            pdf.body_text('No campaigns detected for this user.')

        # Save
        filename = f"user_report_{user_id}_{datetime.now().strftime('%Y%m%d_%H%M%S')}.pdf"
        filepath = os.path.join(REPORTS_DIR, filename)
        pdf.output(filepath)
        self.db.log_report(filename, 'user', filepath, {'user_id': user_id})
        logger.info("User report generated: %s", filepath)

        return filepath

    def generate_campaign_report(self, campaign_id: str) -> str:
        """Generate a campaign-specific report."""
        pdf = SecurityReport()
        pdf.alias_nb_pages()
        pdf.set_auto_page_break(auto=True, margin=20)
        pdf.add_page()

        campaigns = self.db.get_campaigns(100)
        campaign = next((c for c in campaigns if c['id'] == campaign_id), None)
        if not campaign:
            raise ValueError(f"Campaign not found: {campaign_id}")

        pdf.set_font('Helvetica', 'B', 16)
        pdf.set_text_color(30, 41, 59)
        pdf.cell(0, 12, f'Campaign Analysis Report', new_x="LMARGIN", new_y="NEXT", align='C')
        pdf.ln(4)

        pdf.section_title('CAMPAIGN DETAILS')
        pdf.stat_line('Campaign ID', campaign['id'])
        pdf.stat_line('Type', campaign['campaign_type'])
        pdf.stat_line('User', campaign['user_id'])
        pdf.stat_line('Confidence', f"{campaign['confidence']:.1%}")
        pdf.stat_line('Risk Amplifier', f"x{campaign['risk_amplifier']:.1f}")
        pdf.stat_line('Sequence Length', f"{campaign['sequence_length']} queries")
        pdf.stat_line('Detected', datetime.fromtimestamp(campaign['detected_at']).strftime('%Y-%m-%d %H:%M:%S'))
        pdf.stat_line('First Query', datetime.fromtimestamp(campaign['first_query_at']).strftime('%Y-%m-%d %H:%M:%S'))
        pdf.stat_line('Last Query', datetime.fromtimestamp(campaign['last_query_at']).strftime('%Y-%m-%d %H:%M:%S'))

        filename = f"campaign_report_{campaign_id}_{datetime.now().strftime('%Y%m%d_%H%M%S')}.pdf"
        filepath = os.path.join(REPORTS_DIR, filename)
        pdf.output(filepath)
        self.db.log_report(filename, 'campaign', filepath, {'campaign_id': campaign_id})
        logger.info("Campaign report generated: %s", filepath)

        return filepath
