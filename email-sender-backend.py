#!/usr/bin/env python3
"""
Email Sender Backend Stub
A Flask backend stub for contact/email sending with optional SMTP integration.
"""

import os
import re
import smtplib
from email.message import EmailMessage
from flask import Flask, request, jsonify
from flask_cors import CORS
import logging

# Configure logging
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

app = Flask(__name__)
CORS(app)

EMAIL_REGEX = re.compile(r'^[^@\s]+@[^@\s]+\.[^@\s]+$')

class EmailSender:
    """Email sender backend with optional SMTP integration."""

    def __init__(self):
        self.smtp_host = os.getenv('SMTP_HOST')
        self.smtp_port = int(os.getenv('SMTP_PORT', 587))
        self.smtp_user = os.getenv('SMTP_USER')
        self.smtp_password = os.getenv('SMTP_PASSWORD')
        self.smtp_use_tls = os.getenv('SMTP_USE_TLS', 'true').lower() in ('1', 'true', 'yes')
        self.smtp_use_ssl = os.getenv('SMTP_USE_SSL', 'false').lower() in ('1', 'true', 'yes')
        self.default_from = os.getenv('DEFAULT_FROM', self.smtp_user or 'noreply@example.com')
        self.default_to = os.getenv('CONTACT_EMAIL', self.default_from)
        self.enabled = bool(self.smtp_host and self.smtp_user and self.smtp_password)

        if not self.enabled:
            logger.warning('SMTP configuration missing. Email sending will run in stub mode.')

    def validate_email(self, email):
        return bool(email and isinstance(email, str) and EMAIL_REGEX.match(email))

    def send_email(self, subject, message, to_email, from_email=None, sender_name=None):
        payload = {
            'subject': subject,
            'message': message,
            'to': to_email,
            'from': from_email or self.default_from,
            'senderName': sender_name or 'Anonymous'
        }

        if not self.enabled:
            logger.info('Email stub invoked; SMTP is not configured.')
            return self._get_stub_response(payload)

        try:
            msg = EmailMessage()
            sender_address = payload['from']
            if sender_name:
                msg['From'] = f'{sender_name} <{sender_address}>'
            else:
                msg['From'] = sender_address
            msg['To'] = to_email
            msg['Subject'] = subject
            msg.set_content(message)

            if self.smtp_use_ssl:
                with smtplib.SMTP_SSL(self.smtp_host, self.smtp_port, timeout=15) as smtp:
                    smtp.login(self.smtp_user, self.smtp_password)
                    smtp.send_message(msg)
            else:
                with smtplib.SMTP(self.smtp_host, self.smtp_port, timeout=15) as smtp:
                    if self.smtp_use_tls:
                        smtp.starttls()
                    smtp.login(self.smtp_user, self.smtp_password)
                    smtp.send_message(msg)

            logger.info('Email successfully sent to %s', to_email)
            return {'sent': True, 'message': 'Email sent successfully', 'details': payload}

        except Exception as exc:
            logger.error('Email send failure: %s', exc)
            return {
                'sent': False,
                'message': 'Failed to send email',
                'error': str(exc),
                'details': payload
            }

    def _get_stub_response(self, payload):
        return {
            'sent': False,
            'message': 'Email sending is not configured. This endpoint is running in stub mode.',
            'hint': 'Set SMTP_HOST, SMTP_USER, SMTP_PASSWORD, and optionally SMTP_PORT/SMTP_USE_TLS/SMTP_USE_SSL.',
            'details': payload
        }

email_sender = EmailSender()


@app.route('/api/send-email', methods=['POST'])
def send_email_route():
    data = request.get_json(silent=True)
    if not data:
        return jsonify({'error': 'Invalid JSON payload', 'status': 'error'}), 400

    from_email = data.get('fromEmail')
    name = data.get('name')
    subject = data.get('subject') or f'Contact request from {name or from_email or "anonymous"}'
    message = data.get('message')
    to_email = data.get('toEmail') or email_sender.default_to

    if not message or not isinstance(message, str) or not message.strip():
        return jsonify({'error': 'Message is required', 'status': 'error'}), 400

    if not from_email or not email_sender.validate_email(from_email):
        return jsonify({'error': 'Valid fromEmail is required', 'status': 'error'}), 400

    if not to_email or not email_sender.validate_email(to_email):
        return jsonify({'error': 'Valid toEmail is required', 'status': 'error'}), 400

    result = email_sender.send_email(subject.strip(), message.strip(), to_email.strip(), from_email.strip(), name)
    if result.get('sent'):
        return jsonify({'status': 'success', 'data': result})

    return jsonify({'status': 'error', 'error': result.get('message'), 'details': result.get('error')}), 500


@app.route('/api/status', methods=['GET'])
def status():
    return jsonify({
        'status': 'success',
        'service': 'email-sender',
        'smtpConfigured': email_sender.enabled,
        'defaultTo': email_sender.default_to,
        'smtpHost': bool(email_sender.smtp_host)
    })


if __name__ == '__main__':
    app.run(host='0.0.0.0', port=5005, debug=True)
