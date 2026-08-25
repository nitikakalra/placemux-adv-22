
import re
from collections import Counter


class KeywordStuffingDetector:

    STOPWORDS = {
        "and", "the", "with", "for", "from", "that", "this",
        "have", "has", "had", "was", "were", "are", "been",
        "into", "about", "over", "under", "using", "used",
        "use", "work", "worked", "working", "experience",
        "years", "year", "responsible", "responsibilities",
        "including", "through", "their", "they", "them",
        "will", "would", "can", "could", "should", "also",
        "other", "such", "more", "than", "which", "where",
        "when", "while", "who", "our", "your", "you",
        "its", "his", "her", "job", "jobs", "role", "roles",
        "skills", "skill", "knowledge", "ability", "abilities"
    }

    def __init__(
        self,
        minimum_term_count=8,
        minimum_suspicious_terms=3,
        concentration_threshold=0.50
    ):
        self.minimum_term_count = (
            minimum_term_count
        )

        self.minimum_suspicious_terms = (
            minimum_suspicious_terms
        )

        self.concentration_threshold = (
            concentration_threshold
        )

    def normalize_text(self, text):

        if text is None:
            return ""

        text = str(text).lower()

        text = re.sub(
            r"[^a-z0-9\s]",
            " ",
            text
        )

        text = re.sub(
            r"\s+",
            " ",
            text
        )

        return text.strip()

    def analyze(self, text):

        normalized = self.normalize_text(
            text
        )

        if not normalized:

            return {
                "is_suspicious": False,
                "reason": "EMPTY_OR_MISSING_TEXT",
                "risk_score": 0.0,
                "token_count": 0,
                "meaningful_token_count": 0,
                "unique_token_count": 0,
                "repetition_ratio": 0.0,
                "repeated_terms": []
            }

        tokens = normalized.split()

        meaningful_tokens = [
            token
            for token in tokens
            if token not in self.STOPWORDS
            and len(token) >= 3
        ]

        if not meaningful_tokens:

            return {
                "is_suspicious": False,
                "reason": "NO_MEANINGFUL_TOKENS",
                "risk_score": 0.0,
                "token_count": len(tokens),
                "meaningful_token_count": 0,
                "unique_token_count": 0,
                "repetition_ratio": 0.0,
                "repeated_terms": []
            }

        counts = Counter(
            meaningful_tokens
        )

        repeated_terms = [
            {
                "term": term,
                "count": count
            }
            for term, count in counts.items()
            if count >= self.minimum_term_count
        ]

        repeated_terms.sort(
            key=lambda item: item["count"],
            reverse=True
        )

        repeated_token_count = sum(
            item["count"]
            for item in repeated_terms
        )

        repetition_ratio = (
            repeated_token_count
            / len(meaningful_tokens)
        )

        multiple_repeated_terms = (
            len(repeated_terms)
            >= self.minimum_suspicious_terms
        )

        strong_concentration = (
            repetition_ratio
            >= self.concentration_threshold
        )

        extreme_single_term = False

        if counts:

            highest_count = max(
                counts.values()
            )

            highest_term_ratio = (
                highest_count
                / len(meaningful_tokens)
            )

            extreme_single_term = (
                highest_count >= 30
                and highest_term_ratio >= 0.25
            )

        suspicious = (
            (
                multiple_repeated_terms
                and strong_concentration
            )
            or extreme_single_term
        )

        if suspicious:

            risk_score = min(
                1.0,
                (
                    repetition_ratio
                    * 1.4
                )
                + (
                    min(
                        len(repeated_terms),
                        5
                    )
                    / 10.0
                )
            )

            reason = (
                "KEYWORD_STUFFING_DETECTED"
            )

        else:

            risk_score = min(
                0.49,
                repetition_ratio
            )

            reason = "NORMAL_TEXT"

        return {
            "is_suspicious": suspicious,
            "reason": reason,
            "risk_score": round(
                risk_score,
                4
            ),
            "token_count": len(tokens),
            "meaningful_token_count": len(
                meaningful_tokens
            ),
            "unique_token_count": len(counts),
            "repetition_ratio": round(
                repetition_ratio,
                4
            ),
            "repeated_terms": repeated_terms[:10]
        }


def calculate_security_adjusted_score(
    original_score,
    stuffing_result
):

    original_score = float(
        original_score
    )

    if not stuffing_result[
        "is_suspicious"
    ]:

        return round(
            original_score,
            4
        )

    risk = stuffing_result[
        "risk_score"
    ]

    penalty = min(
        original_score * 0.50,
        risk * 0.50
    )

    adjusted_score = max(
        0.0,
        original_score - penalty
    )

    return round(
        adjusted_score,
        4
    )


if __name__ == "__main__":

    detector = KeywordStuffingDetector()

    normal_resume = """
    Software developer with experience in Python,
    JavaScript, React and backend development.
    Built web applications and worked with databases.
    """

    attack_resume = """
    Python Python Python Python Python Python Python Python
    Java Java Java Java Java Java Java Java
    React React React React React React React React
    developer developer developer developer developer developer
    """

    normal_result = detector.analyze(
        normal_resume
    )

    attack_result = detector.analyze(
        attack_resume
    )

    print(
        "PLACEMUX TASK 22 - "
        "KEYWORD STUFFING TEST"
    )

    print("\nNORMAL INPUT")
    print(normal_result)

    print("\nATTACK INPUT")
    print(attack_result)

    original_score = 0.90

    adjusted_score = (
        calculate_security_adjusted_score(
            original_score,
            attack_result
        )
    )

    print("\nRANKING SECURITY TEST")

    print(
        f"Original score: {original_score}"
    )

    print(
        f"Adjusted score: {adjusted_score}"
    )

    if attack_result[
        "is_suspicious"
    ]:

        print(
            "STATUS: ATTACK DETECTED"
        )

    else:

        print(
            "STATUS: ATTACK NOT DETECTED"
        )