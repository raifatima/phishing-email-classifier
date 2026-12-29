"""Run: python build_skill.py   Creates skill.zip for upload, with SKILL.md at the root."""
import os, zipfile
files = ["SKILL.md", "detector.py"] + [f for f in ("model.pkl", "vectorizer.pkl", "multi_model.pkl") if os.path.exists(f)]
with zipfile.ZipFile("skill.zip", "w", zipfile.ZIP_DEFLATED) as z:
    for f in files:
        z.write(f)
print("skill.zip:", files, f"{os.path.getsize('skill.zip')/1e6:.2f} MB (limit 50 MB)")
