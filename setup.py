from setuptools import setup, find_packages

with open("README.md", "r", encoding="utf-8") as fh:
    long_description = fh.read()

setup(
    name="iot-security-scanner",
    version="0.1.0",
    author="Johann Lebel",
    description="Scanner de sécurité pour appareils IoT dans les réseaux d'entreprise",
    long_description=long_description,
    long_description_content_type="text/markdown",
    url="https://github.com/johannlebel/iot-scanner",
    packages=find_packages(where="src"),
    package_dir={"": "src"},
    classifiers=[
        "Development Status :: 3 - Alpha",
        "Intended Audience :: Information Technology",
        "Intended Audience :: System Administrators",
        "Topic :: Security",
        "Topic :: System :: Networking",
        "License :: OSI Approved :: MIT License",
        "Programming Language :: Python :: 3",
        "Programming Language :: Python :: 3.9",
        "Programming Language :: Python :: 3.10",
        "Programming Language :: Python :: 3.11",
    ],
    python_requires=">=3.9",
    install_requires=[
        "python-nmap>=0.7.1",
        "shodan>=1.31.0",
        "requests>=2.31.0",
        "sqlalchemy>=2.0.23",
        "psycopg2-binary>=2.9.9",
        "click>=8.1.7",
        "python-dotenv>=1.0.0",
        "pyyaml>=6.0.1",
        "colorama>=0.4.6",
        "jinja2>=3.1.2",
        "loguru>=0.7.2",
    ],
    entry_points={
        "console_scripts": [
            "iot-scanner=cli:main",
        ],
    },
)
