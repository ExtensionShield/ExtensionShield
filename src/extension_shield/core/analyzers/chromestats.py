"""
Chrome Stats Analyzer

Reads the provider's own risk assessment of a store extension (``risk`` in the
detail response) and records which version that assessment describes.

Only fields the detail response is known to carry are read. Earlier versions also
scored install trends, rating history, developer history, install geography and
similar extensions from fields the response does not contain; those are removed.
"""

# Provenance: derived from ThreatXtension (https://github.com/barvhaim/ThreatXtension),
# MIT per its upstream README (no LICENSE file is published upstream).
# See docs/NOTICE for attribution.

import os
import logging
import requests
from typing import Any, Dict, Optional
from datetime import datetime, timezone
from dotenv import load_dotenv

from extension_shield.core.analyzers import BaseAnalyzer

load_dotenv()
logger = logging.getLogger(__name__)


class ChromeStatsAnalyzer(BaseAnalyzer):
    """Scores the risk assessment chrome-stats.com publishes for an extension."""

    def __init__(self):
        """Initialize the ChromeStatsAnalyzer."""
        super().__init__(name="ChromeStatsAnalyzer")
        self.api_key = os.getenv("CHROMESTATS_API_KEY")
        self.api_base_url = os.getenv("CHROMESTATS_API_URL", "https://chrome-stats.com")
        self.enabled = bool(self.api_key)
        
        if not self.api_key:
            logger.warning("CHROMESTATS_API_KEY not set. Chrome Stats analysis will be disabled.")

    def _make_api_request(self, endpoint: str, params: Optional[Dict] = None) -> Optional[Dict]:
        """
        Make request to Chrome Stats API.
        
        Args:
            endpoint: API endpoint path
            params: Query parameters
            
        Returns:
            API response data or None on error
        """
        if not self.enabled:
            return None
            
        try:
            url = f"{self.api_base_url}/{endpoint}"
            
            # Initialize params if None
            if params is None:
                params = {}
            
            headers = {
                "Content-Type": "application/json",
                "X-API-Key": self.api_key  # Try API key in header
            }
            
            # SSRF protection: only allow chrome-stats.com domain
            from extension_shield.utils.http_safety import safe_get
            ALLOWED_HOSTS = {"chrome-stats.com", ".chrome-stats.com"}
            response = safe_get(url, allowed_hosts=ALLOWED_HOSTS, headers=headers, params=params, timeout=30)
            response.raise_for_status()
            return response.json()
            
        except (requests.exceptions.RequestException, ValueError) as e:
            logger.error("Chrome Stats API error: %s", e)
            return None
        except Exception as e:
            logger.error("Error making Chrome Stats request: %s", e)
            return None

    def _analyze_api_risk_data(self, extension_data: Dict) -> Dict[str, Any]:
        """
        Analyze risk data provided directly by chrome-stats.com API.
        
        This includes riskImpact and riskLikelihood scores with detailed reasons.
        
        Args:
            extension_data: Extension data from API
            
        Returns:
            Analysis of API-provided risk data
        """
        risk_data = extension_data.get('risk', {})
        
        if not risk_data:
            return {
                'has_api_risk_data': False,
                'risk_score': 0,
                'risk_indicators': [],
                'risk_level': 'low'
            }
        
        risk_impact = risk_data.get('riskImpact', 0)
        risk_likelihood = risk_data.get('riskLikelihood', 0)
        impact_reasons = risk_data.get('riskImpactReasons', [])
        likelihood_reasons = risk_data.get('riskLikelihoodReasons', [])
        
        risk_indicators = []
        risk_score = 0
        
        # Process impact reasons (what the extension CAN do)
        for reason in impact_reasons:
            reason_text = reason.get('reason', '')
            severity = reason.get('severity', 'Low')
            description = reason.get('description', '')
            reason_risk = reason.get('risk', 0)
            
            # Add to indicators
            risk_indicators.append(f"[{severity}] {description}")
            
            # Map severity to risk points
            if severity == 'Critical':
                risk_score += min(10, reason_risk // 2)  # Scale down API risk to our scoring
            elif severity == 'High':
                risk_score += min(5, reason_risk // 3)
            elif severity == 'Medium':
                risk_score += min(3, reason_risk // 5)
        
        # Process likelihood reasons (behavioral indicators of malicious intent)
        for reason in likelihood_reasons:
            reason_text = reason.get('reason', '')
            severity = reason.get('severity', 'Low')
            description = reason.get('description', '')
            reason_risk = reason.get('risk', 0)
            
            # Likelihood reasons are MORE important for security scoring
            risk_indicators.append(f"[{severity}] {description}")
            
            # Special handling for critical likelihood indicators
            if reason_text == 'removed-from-store':
                risk_score += 15  # CRITICAL: Extension was removed from store
            elif severity == 'Critical':
                risk_score += min(12, abs(reason_risk) * 2)
            elif severity == 'High':
                risk_score += min(8, abs(reason_risk) * 2)
            elif severity == 'Medium':
                risk_score += min(4, abs(reason_risk))
        
        # Determine risk level
        if risk_score >= 15 or risk_likelihood >= 3:
            risk_level = 'critical'
        elif risk_score >= 10 or risk_likelihood >= 2:
            risk_level = 'high'
        elif risk_score >= 5 or risk_likelihood >= 1:
            risk_level = 'medium'
        else:
            risk_level = 'low'
        
        return {
            'has_api_risk_data': True,
            'risk_impact': risk_impact,
            'risk_likelihood': risk_likelihood,
            'impact_reasons_count': len(impact_reasons),
            'likelihood_reasons_count': len(likelihood_reasons),
            'risk_indicators': risk_indicators,
            'risk_score': min(20, risk_score),  # Cap at 20 points for API risk data
            'risk_level': risk_level
        }

    def analyze(
        self, extension_dir: str, manifest: Optional[Dict] = None, metadata: Optional[Dict] = None
    ) -> Optional[Dict]:
        """
        Analyze Chrome extension using Chrome Stats API.
        
        Args:
            extension_dir: Path to the extracted extension directory
            manifest: Parsed manifest.json (optional)
            metadata: Additional metadata including extension_id (required)
            
        Returns:
            Analysis results with behavioral threat intelligence
        """
        if not self.enabled:
            return {
                'enabled': False,
                'message': 'Chrome Stats analysis disabled (API key not configured)',
            }
        
        if not metadata or 'extension_id' not in metadata:
            logger.warning("Extension ID not provided, cannot perform Chrome Stats analysis")
            return {
                'enabled': False,
                'error': 'Extension ID required for Chrome Stats analysis',
            }
        
        extension_id = metadata['extension_id']
        logger.info("Chrome Stats: Analyzing extension %s", extension_id)
        
        # Fetch extension details from Chrome Stats API
        # API endpoint: /api/detail?id={extension_id}
        extension_data = self._make_api_request("api/detail", params={'id': extension_id})
        
        if not isinstance(extension_data, dict) or not extension_data:
            return {
                'enabled': False,
                'error': 'Failed to fetch Chrome Stats data',
            }

        risk = extension_data.get('risk')
        provider_risk_present = isinstance(risk, dict) and (
            any(type(risk.get(key)) is int for key in ('riskImpact', 'riskLikelihood'))
            or any(
                isinstance(risk.get(key), list) and risk[key]
                for key in ('riskImpactReasons', 'riskLikelihoodReasons')
            )
        )
        if not provider_risk_present:
            return {'enabled': False, 'error': 'Chrome Stats response contains no risk evidence'}

        api_risk_analysis = self._analyze_api_risk_data(extension_data)
        total_risk_score = api_risk_analysis['risk_score']

        if total_risk_score >= 20 or api_risk_analysis['risk_level'] == 'critical':
            overall_risk = 'critical'
        elif total_risk_score >= 15:
            overall_risk = 'high'
        elif total_risk_score >= 8:
            overall_risk = 'medium'
        else:
            overall_risk = 'low'

        # The assessment describes the version the provider last saw. Record it
        # next to the version that was scanned so the two are never assumed equal.
        provider_version = _version_text(extension_data.get('version'))
        scanned_version = _version_text((manifest or {}).get('version'))
        if provider_version and scanned_version:
            version_match: Optional[bool] = provider_version == scanned_version
        else:
            version_match = None
        as_of = extension_data.get('asOfDate')

        return {
            'enabled': True,
            'extension_id': extension_id,
            'overall_risk_level': overall_risk,
            'total_risk_score': total_risk_score,
            'risk_indicators': list(api_risk_analysis['risk_indicators']),
            'api_risk_analysis': api_risk_analysis,
            'provider_version': provider_version,
            'scanned_version': scanned_version,
            'version_match': version_match,
            'as_of_date': as_of if isinstance(as_of, str) else None,
            'analyzed_at': datetime.now(timezone.utc).isoformat(),
        }


def _version_text(value: Any) -> Optional[str]:
    """A version as a trimmed string, or None when there is none."""
    if isinstance(value, bool) or not isinstance(value, (str, int, float)):
        return None
    text = str(value).strip()
    return text or None
