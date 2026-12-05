"""
Scoring Confidence Tests

Checks how missing or incomplete evidence affects confidence and explanations.
"""

import pytest
import sys
from pathlib import Path

# Add tests directory to path
sys.path.insert(0, str(Path(__file__).parent.parent))

from scoring.utils import (
    make_min_signal_pack,
    add_webstore_stats,
    add_network_analysis,
    make_test_manifest,
)
from extension_shield.scoring.engine import ScoringEngine



class TestExplanationIncludesConfidence:
    """Test that explanation includes confidence information."""
    
    @pytest.fixture
    def engine(self):
        """Create a scoring engine instance."""
        return ScoringEngine(weights_version="v1")
    
    @pytest.fixture
    def manifest(self):
        """Create a test manifest."""
        return make_test_manifest()
    
    def test_explanation_includes_overall_confidence(self, engine, manifest):
        """
        Test: Explanation should include overall_confidence field.
        """
        pack = make_min_signal_pack(scan_id="confidence-test")
        add_network_analysis(pack)
        add_webstore_stats(pack, installs=10000)
        
        result = engine.calculate_scores(pack, manifest)
        explanation = engine.get_explanation()
        
        print(f"\nOverall confidence in result: {result.overall_confidence}")
        print(f"Overall confidence in explanation: {explanation.overall_confidence}")
        
        assert hasattr(explanation, "overall_confidence"), (
            "Explanation should have overall_confidence"
        )
        assert 0 <= explanation.overall_confidence <= 1, (
            f"Overall confidence should be in [0,1], got {explanation.overall_confidence}"
        )
    
    def test_explanation_layer_includes_confidence(self, engine, manifest):
        """
        Test: Each layer in explanation should include its confidence.
        """
        pack = make_min_signal_pack(scan_id="layer-confidence")
        add_network_analysis(pack)
        add_webstore_stats(pack, installs=10000)
        
        result = engine.calculate_scores(pack, manifest)
        explanation = engine.get_explanation()
        
        for layer_name in ["security", "privacy", "governance"]:
            layer = getattr(explanation, layer_name, None)
            assert layer is not None, f"{layer_name} layer should exist"
            assert hasattr(layer, "confidence"), f"{layer_name} should have confidence"
            print(f"  {layer_name} layer confidence: {layer.confidence}")
            assert 0 <= layer.confidence <= 1, (
                f"{layer_name} confidence should be in [0,1], got {layer.confidence}"
            )


if __name__ == "__main__":
    pytest.main([__file__, "-v", "-s"])

