
import numpy as np
import pandas as pd

from sklearn.compose import ColumnTransformer
from sklearn.impute import SimpleImputer
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import OneHotEncoder, StandardScaler

from machine_learning.feature_extractor import FEATURE_COLUMNS


CATEGORICAL_COLUMNS = (
    "ip_version",
    "protocol",
)

NUMERICAL_COLUMNS = tuple(
    column
    for column in FEATURE_COLUMNS
    if column not in CATEGORICAL_COLUMNS
)


class TrafficPreprocessor:
    """Preprocess extracted traffic features without data leakage."""

    def __init__(self):
        categorical_pipeline = Pipeline(
            steps=[
                (
                    "imputer",
                    SimpleImputer(
                        strategy="most_frequent",
                        keep_empty_features=True,
                    ),
                ),
                (
                    "encoder",
                    OneHotEncoder(
                        handle_unknown="ignore",
                        sparse_output=False,
                    ),
                ),
            ]
        )

        numerical_pipeline = Pipeline(
            steps=[
                (
                    "imputer",
                    SimpleImputer(
                        strategy="median",
                        keep_empty_features=True,
                    ),
                ),
                ("scaler", StandardScaler()),
            ]
        )

        self.pipeline = ColumnTransformer(
            transformers=[
                (
                    "categorical",
                    categorical_pipeline,
                    list(CATEGORICAL_COLUMNS),
                ),
                (
                    "numerical",
                    numerical_pipeline,
                    list(NUMERICAL_COLUMNS),
                ),
            ],
            remainder="drop",
        )

        self.is_fitted = False

    def _prepare_data(self, features):
        """Validate and arrange input features in the approved order."""

        if isinstance(features, pd.DataFrame):
            data = features.copy()
        elif isinstance(features, (list, tuple)):
            data = pd.DataFrame(features)
        else:
            raise TypeError(
                "Features must be a pandas DataFrame, list, or tuple."
            )

        missing_columns = [
            column
            for column in FEATURE_COLUMNS
            if column not in data.columns
        ]

        extra_columns = [
            column
            for column in data.columns
            if column not in FEATURE_COLUMNS
        ]

        if missing_columns:
            raise ValueError(
                f"Missing required features: {missing_columns}"
            )

        if extra_columns:
            raise ValueError(
                f"Unexpected features: {extra_columns}"
            )

        data = data.loc[:, list(FEATURE_COLUMNS)]

        for column in FEATURE_COLUMNS:
            data[column] = pd.to_numeric(
                data[column],
                errors="raise",
            )

        values = data.to_numpy(dtype=float)

        if np.isinf(values).any():
            raise ValueError("Input features cannot contain infinity.")

        return data

    def fit_transform(self, training_features):
        """Fit using training data and transform that same data."""

        data = self._prepare_data(training_features)

        if data.empty:
            raise ValueError("Training features cannot be empty.")

        result = self.pipeline.fit_transform(data)
        self.is_fitted = True

        return result

    def transform(self, features):
        """Transform data using previously fitted training statistics."""

        if not self.is_fitted:
            raise RuntimeError(
                "Preprocessor must be fitted before transform."
            )

        data = self._prepare_data(features)

        return self.pipeline.transform(data)

    def get_feature_names(self):
        """Return names of the transformed features."""

        if not self.is_fitted:
            raise RuntimeError(
                "Preprocessor must be fitted before getting feature names."
            )

        return self.pipeline.get_feature_names_out().tolist()
