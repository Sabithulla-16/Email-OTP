# Publishing Valtry Python SDK to PyPI

## 1. Install build tools
```bash
pip install --upgrade build twine
```

## 2. Build distributions
```bash
cd valtry-python
python -m build
```

This generates `dist/valtry-0.1.0-py3-none-any.whl` and `dist/valtry-0.1.0.tar.gz`.

## 3. Validate metadata
```bash
twine check dist/*
```

## 4. Publish to TestPyPI (recommended first)
```bash
twine upload --repository testpypi dist/*
```

## 5. Publish to PyPI
```bash
twine upload dist/*
```
