
import pandas as pd
import numpy as np


class PoisoningDetector:

    def __init__(self):
        pass

    @staticmethod
    def _numeric_columns(df):
        return list(
            df.select_dtypes(include=[np.number]).columns
        )

    @staticmethod
    def _robust_outlier_mask(series):
        """
        IQR-based outlier detection.

        More robust than a standard-deviation rule when a small
        number of poisoned records can strongly affect the mean/std.
        """

        values = pd.to_numeric(
            series,
            errors="coerce"
        )

        valid = values.dropna()

        if len(valid) < 4:
            return pd.Series(
                False,
                index=series.index
            )

        q1 = valid.quantile(0.25)
        q3 = valid.quantile(0.75)

        iqr = q3 - q1

        if iqr == 0:
            return pd.Series(
                False,
                index=series.index
            )

        lower_bound = q1 - 3.0 * iqr
        upper_bound = q3 + 3.0 * iqr

        return (
            (values < lower_bound)
            | (values > upper_bound)
        ).fillna(False)

    def detect(self, dataframe):

        if dataframe is None or dataframe.empty:
            return {
                "status": "REJECT",
                "rows_checked": 0,
                "suspicious_rows": 0,
                "suspicious_rate": 0.0,
                "reasons": ["EMPTY_DATASET"]
            }

        df = dataframe.copy()

        suspicious_masks = []
        reasons = []

        # ---------------------------------------------------------
        # 1. Duplicate records
        # ---------------------------------------------------------

        duplicate_mask = df.duplicated(
            keep="first"
        )

        if duplicate_mask.any():

            suspicious_masks.append(
                duplicate_mask
            )

            reasons.append(
                f"DUPLICATE_ROWS:{int(duplicate_mask.sum())}"
            )

        # ---------------------------------------------------------
        # 2. Invalid negative interaction values
        # ---------------------------------------------------------

        interaction_columns = [
            "impressions",
            "clicks",
            "applications",
            "shortlists",
            "views"
        ]

        for column in interaction_columns:

            if column not in df.columns:
                continue

            values = pd.to_numeric(
                df[column],
                errors="coerce"
            )

            invalid_mask = (
                values < 0
            ).fillna(False)

            if invalid_mask.any():

                suspicious_masks.append(
                    invalid_mask
                )

                reasons.append(
                    f"NEGATIVE_VALUES:{column}:"
                    f"{int(invalid_mask.sum())}"
                )

        # ---------------------------------------------------------
        # 3. Impossible interaction relationships
        # ---------------------------------------------------------

        if {
            "clicks",
            "impressions"
        }.issubset(df.columns):

            clicks = pd.to_numeric(
                df["clicks"],
                errors="coerce"
            )

            impressions = pd.to_numeric(
                df["impressions"],
                errors="coerce"
            )

            impossible_clicks = (
                clicks > impressions
            ).fillna(False)

            if impossible_clicks.any():

                suspicious_masks.append(
                    impossible_clicks
                )

                reasons.append(
                    "CLICKS_GREATER_THAN_IMPRESSIONS:"
                    f"{int(impossible_clicks.sum())}"
                )

        if {
            "applications",
            "clicks"
        }.issubset(df.columns):

            applications = pd.to_numeric(
                df["applications"],
                errors="coerce"
            )

            clicks = pd.to_numeric(
                df["clicks"],
                errors="coerce"
            )

            impossible_applications = (
                applications > clicks
            ).fillna(False)

            if impossible_applications.any():

                suspicious_masks.append(
                    impossible_applications
                )

                reasons.append(
                    "APPLICATIONS_GREATER_THAN_CLICKS:"
                    f"{int(impossible_applications.sum())}"
                )

        # ---------------------------------------------------------
        # 4. Robust numeric outlier detection
        # ---------------------------------------------------------

        for column in self._numeric_columns(df):

            outlier_mask = self._robust_outlier_mask(
                df[column]
            )

            if outlier_mask.any():

                suspicious_masks.append(
                    outlier_mask
                )

                reasons.append(
                    f"STATISTICAL_OUTLIER:{column}:"
                    f"{int(outlier_mask.sum())}"
                )

        # ---------------------------------------------------------
        # 5. Combine all suspicious records
        # ---------------------------------------------------------

        if suspicious_masks:

            combined_mask = suspicious_masks[0].copy()

            for mask in suspicious_masks[1:]:

                combined_mask = (
                    combined_mask | mask
                )

            suspicious_count = int(
                combined_mask.sum()
            )

        else:

            suspicious_count = 0

        suspicious_rate = (
            suspicious_count / len(df)
        )

        # ---------------------------------------------------------
        # 6. Security decision
        # ---------------------------------------------------------

        if suspicious_count > 0:

            status = "QUARANTINE"

        else:

            status = "PASS"

        return {
            "status": status,
            "rows_checked": len(df),
            "suspicious_rows": suspicious_count,
            "suspicious_rate": round(
                suspicious_rate,
                6
            ),
            "reasons": reasons
        }


if __name__ == "__main__":

    print("=" * 70)
    print("PLACEMUX TASK 22 - POISONING DETECTION")
    print("=" * 70)

    # ---------------------------------------------------------
    # Clean dataset
    # ---------------------------------------------------------

    clean_data = pd.DataFrame({
        "candidate_id": [1, 2, 3, 4, 5, 6],
        "impressions": [10, 12, 8, 15, 11, 14],
        "clicks": [2, 3, 1, 4, 2, 3],
        "applications": [0, 1, 0, 1, 0, 1]
    })

    detector = PoisoningDetector()

    clean_result = detector.detect(
        clean_data
    )

    print("\nCLEAN DATASET")
    print(clean_result)

    # ---------------------------------------------------------
    # Deliberately poisoned dataset
    # ---------------------------------------------------------

    poisoned_data = pd.DataFrame({
        "candidate_id": [1, 2, 3, 4, 5, 6, 7],
        "impressions": [10, 12, 8, 15, 11, 14, 1],
        "clicks": [2, 3, 1, 4, 2, 3, 999],
        "applications": [0, 1, 0, 1, 0, 1, 500]
    })

    poisoned_result = detector.detect(
        poisoned_data
    )

    print("\nPOISONED DATASET")
    print(poisoned_result)

    if poisoned_result["status"] == "QUARANTINE":

        print(
            "\nSTATUS: SUSPICIOUS TRAINING DATA "
            "DETECTED AND QUARANTINED"
        )

    else:

        print(
            "\nSTATUS: POISONING ATTACK "
            "NOT DETECTED"
        )