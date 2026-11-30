# AML505 – Self-Improving Text Cipher Research Project

# 1. Project Overview

This project implements a self-improving text encryption system designed to encrypt and decrypt aviation-related flight manuals. It focuses on secure file processing, entropy optimization, and encryption performance evaluation.

The primary research objective was to achieve the theoretical maximum Shannon entropy of 8.00 bits per byte. The research successfully achieved this theoretical maximum, demonstrating maximum byte-level entropy in the evaluated encrypted output.

# 2. Folder Structure

The project directory is organized as follows:

AML505/

│

├── manuals_pdf/

│   └── Add flight manuals (PDF files) here

│

├── manuals_txt/

│   └── Store generated .txt, .salt and .enc files here

│

├── Output_Results_screenshots/

│   └── Execution results and evaluation screenshots

│

├── cipher_menu.py

├── eval_manuals.py

├── extract_manuals.py

├── results.json

├── self_improving_text_cipher.py

└── syllabus_demo.py

# 3. Input Instructions

manuals_pdf

- Add the original flight manuals in PDF format to this folder.
- Multiple flight manuals can be placed inside the folder.
- These PDFs serve as the primary input documents for the research and evaluation process.

manuals_txt

- This folder is intended for the generated text and encryption-related files.
- Extracted ".txt" files are stored here.
- Encrypted ".enc" files and their corresponding ".salt" files should also be stored here.
- Keep the associated salt files available because they are required for the corresponding decryption process.

# 4. Execution

1. Place the required flight manuals inside "manuals_pdf".
2. Run "extract_manuals.py" to extract text from the PDF manuals.
3. Use "eval_manuals.py" to evaluate the manuals and encryption results.
4. Run "cipher_menu.py" to access the encryption and decryption operations.
5. Use "syllabus_demo.py" for the demonstration workflow.
6. Check "results.json" and "Output_Results_screenshots" for evaluation results and execution evidence.

# 5. Research Objective and Achievement

The central objective of this research is to achieve the theoretical maximum Shannon entropy of 8.00 bits per byte in encrypted output.

Research achievement: 8.00 bits per byte achieved.

This represents the theoretical upper limit of byte-level Shannon entropy, where all 256 possible byte values have an equal probability of occurrence.

The research investigates self-improving encryption, encrypted data characteristics, and evaluation of the resulting output.

# 6. Important Notes

- Always place original PDF flight manuals in "manuals_pdf".
- Keep extracted text, encrypted files, and their corresponding salt files organized in "manuals_txt".
- Do not separate an encrypted ".enc" file from its corresponding ".salt" file.
- Preserve "results.json" and the screenshots for research documentation.
- Do not modify the original source files unless necessary.
