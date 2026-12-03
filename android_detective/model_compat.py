"""Compatibility loader for scikit-learn 1.0.x pickled RandomForest models."""

import pickle
import warnings

import numpy as np
import sklearn.tree._tree as _tree
from sklearn.exceptions import InconsistentVersionWarning
from sklearn.tree import DecisionTreeClassifier


class _CompatTreeWrapper:
    """Wrap sklearn.tree._tree.Tree to upgrade 1.0.x pickled node/value layouts."""

    _expected_dtype = None

    @classmethod
    def expected_dtype(cls):
        if cls._expected_dtype is None:
            dt = DecisionTreeClassifier().fit([[0, 0], [1, 1]], [0, 1])
            cls._expected_dtype = dt.tree_.__getstate__()["nodes"].dtype
        return cls._expected_dtype

    def __init__(self, *args, **kwargs):
        self._tree = _tree.Tree(*args, **kwargs)

    def __setstate__(self, state):
        nodes = state["nodes"]
        if "missing_go_to_left" not in nodes.dtype.names:
            new_nodes = np.zeros(len(nodes), dtype=self.expected_dtype())
            for name in nodes.dtype.names:
                new_nodes[name] = nodes[name]
            new_nodes["missing_go_to_left"] = 0
            state["nodes"] = new_nodes

            # sklearn < 1.4 stored raw sample counts in values; >= 1.4 expects normalized probabilities
            values = state["values"]
            sums = values.sum(axis=-1, keepdims=True)
            sums[sums == 0] = 1.0
            state["values"] = values / sums

        self._tree.__setstate__(state)

    def __getattr__(self, name):
        return getattr(self._tree, name)


class _SklearnCompatUnpickler(pickle.Unpickler):
    def find_class(self, module, name):
        if module == "sklearn.tree._tree" and name == "Tree":
            return _CompatTreeWrapper
        return super().find_class(module, name)


def load_model_compat(model_location: str) -> dict:
    """Load pickled RandomForest model, upgrading sklearn 1.0.x state if needed."""
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", InconsistentVersionWarning)
        with open(model_location, "rb") as f:
            saved_file = _SklearnCompatUnpickler(f).load()

    model = saved_file["model"]
    if not hasattr(model, "estimator") and hasattr(model, "base_estimator"):
        model.estimator = model.base_estimator
    if not hasattr(model, "estimator_") and hasattr(model, "base_estimator_"):
        model.estimator_ = model.base_estimator_
    for est in getattr(model, "estimators_", []):
        if isinstance(est.tree_, _CompatTreeWrapper):
            est.tree_ = est.tree_._tree
        if not hasattr(est, "monotonic_cst"):
            est.monotonic_cst = None

    return saved_file
