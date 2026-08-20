"""
===========================================================================
 STEP 3b — INTRUSION DETECTION SYSTEM (IDS) — MODEL TRAINING
 step3b_train_ids_model.py
===========================================================================
 Architecture: Convolutional-style LSTM-free Autoencoder
   Input(10) → Linear(10→16) → BN → ReLU
             → Linear(16→8)  → BN → ReLU   [BOTTLENECK encoder]
             → Linear(8→4)   → ReLU
             → Linear(4→8)   → BN → ReLU   [BOTTLENECK decoder]
             → Linear(8→16)  → BN → ReLU
             → Linear(16→10) → Sigmoid

 Training: only on NORMAL samples (unsupervised anomaly detection).
 Anomaly score = MSE reconstruction error.
 Threshold = 95th-percentile of reconstruction errors on the hold-out set.

 Saved artefacts:
   models/ids_autoencoder.pth   – trained weights
   models/feature_scaler.pkl    – StandardScaler fitted on training data
   models/anomaly_threshold.txt – float threshold for real-time IDS

 Run:  python step3b_train_ids_model.py
===========================================================================
"""

import sys
import json
import joblib
import numpy as np
import pandas as pd

import torch
import torch.nn as nn
import torch.nn.functional as F
from torch.utils.data import DataLoader, TensorDataset
from sklearn.preprocessing import StandardScaler
from sklearn.metrics import (classification_report, roc_auc_score,
                               precision_recall_fscore_support)

sys.path.insert(0, str(__import__("pathlib").Path(__file__).parent.parent))
from config import (
    TRAINING_CSV, MODEL_FILE, SCALER_FILE, THRESHOLD_FILE,
    MODEL_INPUT_DIM, ANOMALY_THRESHOLD_PERCENTILE, MODELS_DIR,
)

DEVICE = torch.device("cuda" if torch.cuda.is_available() else "cpu")
EPOCHS      = 30
BATCH_SIZE  = 256
LR          = 1e-3
SEED        = 42
torch.manual_seed(SEED)
np.random.seed(SEED)


# ════════════════════════════════════════════════════════════════════════════════
#  MODEL DEFINITION
# ════════════════════════════════════════════════════════════════════════════════

class CANAutoencoder(nn.Module):
    """
    Deep autoencoder for unsupervised CAN bus anomaly detection.
    Trained exclusively on normal traffic; high reconstruction MSE → anomaly.
    """

    def __init__(self, input_dim: int = MODEL_INPUT_DIM):
        super().__init__()

        # ── Encoder ──────────────────────────────────────────────────────
        self.encoder = nn.Sequential(
            nn.Linear(input_dim, 16),
            nn.BatchNorm1d(16),
            nn.ReLU(),
            nn.Linear(16, 8),
            nn.BatchNorm1d(8),
            nn.ReLU(),
            nn.Linear(8, 4),
            nn.ReLU(),
        )

        # ── Decoder ──────────────────────────────────────────────────────
        self.decoder = nn.Sequential(
            nn.Linear(4, 8),
            nn.BatchNorm1d(8),
            nn.ReLU(),
            nn.Linear(8, 16),
            nn.BatchNorm1d(16),
            nn.ReLU(),
            nn.Linear(16, input_dim),
            nn.Sigmoid(),           # features are normalised to [0,1]
        )

    def forward(self, x: torch.Tensor) -> torch.Tensor:
        return self.decoder(self.encoder(x))

    @torch.no_grad()
    def reconstruction_errors(self, x: torch.Tensor) -> torch.Tensor:
        """Return per-sample MSE reconstruction error (shape: [N])."""
        self.eval()
        recon = self.forward(x)
        return F.mse_loss(recon, x, reduction="none").mean(dim=1)

    def encode(self, x: torch.Tensor) -> torch.Tensor:
        return self.encoder(x)


# ════════════════════════════════════════════════════════════════════════════════
#  DATA LOADING
# ════════════════════════════════════════════════════════════════════════════════

def load_data():
    """Load the CSV, split features/labels, fit StandardScaler on normals."""
    print(f"[IDS-TRAIN] Loading data from {TRAINING_CSV} …")
    df = pd.read_csv(TRAINING_CSV)

    feature_cols = [c for c in df.columns if c != "label"]
    X = df[feature_cols].values.astype(np.float32)
    y = df["label"].values.astype(int)

    # ── StandardScaler fitted ONLY on normal frames ───────────────────────
    X_normal = X[y == 0]
    scaler   = StandardScaler()
    scaler.fit(X_normal)
    X_scaled = scaler.transform(X).astype(np.float32)

    # After scaling, clip to [0,1] for Sigmoid compatibility
    # (not strictly necessary but keeps activations stable)
    X_scaled = np.clip(X_scaled, -3, 3)         # 3-sigma clamp
    # Normalise clamped to [0, 1]
    X_scaled = (X_scaled + 3) / 6.0

    # ── Split: 80 / 20 (stratified) ───────────────────────────────────────
    from sklearn.model_selection import train_test_split
    (X_tr, X_val, y_tr, y_val) = train_test_split(
        X_scaled, y, test_size=0.20, random_state=SEED, stratify=y)

    # ── Training set: normal frames only ──────────────────────────────────
    X_train_normal = X_tr[y_tr == 0]

    print(f"[IDS-TRAIN] Train (normal): {len(X_train_normal):,}  |  "
          f"Val (all): {len(X_val):,}")

    return X_train_normal, X_val, y_val, scaler


# ════════════════════════════════════════════════════════════════════════════════
#  TRAINING LOOP
# ════════════════════════════════════════════════════════════════════════════════

def train(model: CANAutoencoder,
          X_train: np.ndarray) -> list:
    """Train the autoencoder; returns list of epoch losses."""
    dataset = TensorDataset(torch.tensor(X_train))
    loader  = DataLoader(dataset, batch_size=BATCH_SIZE,
                          shuffle=True, num_workers=0)
    optim   = torch.optim.Adam(model.parameters(), lr=LR, weight_decay=1e-5)
    scheduler = torch.optim.lr_scheduler.CosineAnnealingLR(optim, EPOCHS)
    criterion = nn.MSELoss()

    losses = []
    model.to(DEVICE).train()
    print(f"\n[IDS-TRAIN] Training on {DEVICE} for {EPOCHS} epochs …\n")

    for epoch in range(1, EPOCHS + 1):
        epoch_loss = 0.0
        for (xb,) in loader:
            xb = xb.to(DEVICE)
            optim.zero_grad()
            recon = model(xb)
            loss  = criterion(recon, xb)
            loss.backward()
            optim.step()
            epoch_loss += loss.item() * len(xb)

        epoch_loss /= len(X_train)
        scheduler.step()
        losses.append(epoch_loss)

        if epoch % 5 == 0 or epoch == 1:
            print(f"  Epoch {epoch:03d}/{EPOCHS}  |  "
                  f"Loss = {epoch_loss:.6f}  |  "
                  f"LR = {scheduler.get_last_lr()[0]:.2e}")

    return losses


# ════════════════════════════════════════════════════════════════════════════════
#  EVALUATION
# ════════════════════════════════════════════════════════════════════════════════

def evaluate(model: CANAutoencoder,
             X_val: np.ndarray,
             y_val: np.ndarray,
             threshold: float) -> None:
    """Print classification metrics for the chosen threshold."""
    model.eval()
    X_t  = torch.tensor(X_val).to(DEVICE)
    errs = model.reconstruction_errors(X_t).cpu().numpy()
    y_pred = (errs > threshold).astype(int)

    prec, rec, f1, _ = precision_recall_fscore_support(
        y_val, y_pred, average="binary", zero_division=0)
    try:
        auc = roc_auc_score(y_val, errs)
    except Exception:
        auc = float("nan")

    print(f"\n[IDS-TRAIN] ─── Evaluation (threshold = {threshold:.6f}) ───")
    print(f"  Precision : {prec:.4f}")
    print(f"  Recall    : {rec:.4f}")
    print(f"  F1 Score  : {f1:.4f}")
    print(f"  ROC-AUC   : {auc:.4f}")
    print(classification_report(y_val, y_pred,
                                 target_names=["Normal", "Attack"],
                                 zero_division=0))


# ════════════════════════════════════════════════════════════════════════════════
#  MAIN
# ════════════════════════════════════════════════════════════════════════════════

def main():
    print("=" * 65)
    print(" STEP 3b — PyTorch Autoencoder IDS Trainer")
    print(f" Device : {DEVICE}")
    print("=" * 65)

    X_train, X_val, y_val, scaler = load_data()

    model  = CANAutoencoder(input_dim=MODEL_INPUT_DIM)
    losses = train(model, X_train)

    # ── Compute anomaly threshold on VALIDATION NORMAL frames ─────────────
    model.eval()
    X_val_t  = torch.tensor(X_val).to(DEVICE)
    val_errs = model.reconstruction_errors(X_val_t).cpu().numpy()

    # Only use normal-class errors to set the threshold
    normal_errs = val_errs[y_val == 0]
    threshold   = float(np.percentile(normal_errs,
                                       ANOMALY_THRESHOLD_PERCENTILE))
    print(f"\n[IDS-TRAIN] Anomaly threshold "
          f"(p{ANOMALY_THRESHOLD_PERCENTILE}): {threshold:.6f}")

    # ── Evaluate ──────────────────────────────────────────────────────────
    evaluate(model, X_val, y_val, threshold)

    # ── Save artefacts ────────────────────────────────────────────────────
    torch.save(model.state_dict(), MODEL_FILE)
    joblib.dump(scaler, SCALER_FILE)
    with open(THRESHOLD_FILE, "w", encoding="utf-8") as f:
        f.write(str(threshold))

    # Save loss curve as JSON (for reporting)
    with open(MODELS_DIR / "training_losses.json", "w", encoding="utf-8") as f:
        json.dump(losses, f)

    print(f"\n[IDS-TRAIN] ✓ Model     saved → {MODEL_FILE}")
    print(f"[IDS-TRAIN] ✓ Scaler    saved → {SCALER_FILE}")
    print(f"[IDS-TRAIN] ✓ Threshold saved → {THRESHOLD_FILE}")


if __name__ == "__main__":
    main()