
from collections import defaultdict
from datetime import datetime, timezone


class ExtractionDetector:

    def __init__(
        self,
        request_limit=20,
        repeated_query_limit=8,
        extraction_risk_threshold=0.70
    ):
        self.request_limit = request_limit
        self.repeated_query_limit = repeated_query_limit
        self.extraction_risk_threshold = extraction_risk_threshold
        self.client_requests = defaultdict(list)
        self.client_queries = defaultdict(list)

    def record_request(
        self,
        client_id,
        query_signature,
        timestamp=None
    ):
        if timestamp is None:
            timestamp = datetime.now(
                timezone.utc
            ).isoformat()

        self.client_requests[client_id].append(
            timestamp
        )
        self.client_queries[client_id].append(
            query_signature
        )

    def analyze_client(self, client_id):

        requests = self.client_requests.get(
            client_id,
            []
        )

        queries = self.client_queries.get(
            client_id,
            []
        )

        request_count = len(requests)

        if request_count == 0:
            return {
                "client_id": client_id,
                "status": "NORMAL",
                "risk_score": 0.0,
                "reason": "NO_REQUESTS"
            }

        unique_queries = len(
            set(queries)
        )

        repeated_queries = (
            request_count - unique_queries
        )

        request_risk = min(
            request_count / self.request_limit,
            1.0
        )

        repetition_risk = min(
            repeated_queries / self.repeated_query_limit,
            1.0
        )

        risk_score = (
            request_risk * 0.5
            + repetition_risk * 0.5
        )

        if risk_score >= self.extraction_risk_threshold:
            status = "BLOCKED"
            reason = (
                "MODEL_EXTRACTION_OR_SCRAPING_RISK"
            )
        elif risk_score >= 0.40:
            status = "SUSPICIOUS"
            reason = (
                "ABNORMAL_QUERY_BEHAVIOUR"
            )
        else:
            status = "NORMAL"
            reason = (
                "NORMAL_CLIENT_BEHAVIOUR"
            )

        return {
            "client_id": client_id,
            "request_count": request_count,
            "unique_queries": unique_queries,
            "repeated_queries": repeated_queries,
            "risk_score": round(
                risk_score,
                4
            ),
            "status": status,
            "reason": reason
        }


if __name__ == "__main__":

    detector = ExtractionDetector()

    print(
        "PLACEMUX TASK 22 - "
        "EXTRACTION / SCRAPING TEST"
    )

    normal_client = "client_normal"

    for i in range(5):
        detector.record_request(
            normal_client,
            f"normal-query-{i}"
        )

    normal_result = detector.analyze_client(
        normal_client
    )

    print("\nNORMAL CLIENT")
    print(normal_result)

    attack_client = "client_attacker"

    for i in range(30):
        detector.record_request(
            attack_client,
            "same-probing-query"
        )

    attack_result = detector.analyze_client(
        attack_client
    )

    print("\nATTACK CLIENT")
    print(attack_result)

    if attack_result["status"] == "BLOCKED":
        print(
            "\nSTATUS: EXTRACTION ATTACK "
            "DETECTED AND BLOCKED"
        )
    else:
        print(
            "\nSTATUS: EXTRACTION ATTACK "
            "NOT BLOCKED"
        )