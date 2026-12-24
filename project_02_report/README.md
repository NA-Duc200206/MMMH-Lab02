# Report LaTeX Template

1. Cấu trúc thư mục

```text
.
├── main.tex                    # File gốc nạp các phần từ sections/
├── main.pdf                    # File PDF kết quả xuất ra ở thư mục gốc
├── sections/                   # Từng chương/phần của báo cáo (00_frontmatter..06_future_work)
├── hcmus-report-template.sty   # File cấu hình gói lệnh, định dạng trang, header/footer
├── citations.bib               # File tài liệu tham khảo (BibTeX)
├── images/                     # Thư mục chứa hình ảnh (logo trường, hình minh họa...)
│   └── hcmus.png
└── build/                      # Thư mục chứa các file tạm khi biên dịch (.aux, .log, .toc, .xdv...)
```

## 2. Yêu cầu cài đặt

Template sử dụng gói `fontspec` để hỗ trợ tiếng Việt và font chữ hệ thống, do đó **bắt buộc biên dịch bằng `XeLaTeX`** (không dùng `pdfLaTeX`).

- **Arch Linux / Manjaro:**
  ```bash
  sudo pacman -S texlive-basic texlive-latex texlive-latexrecommended texlive-latexextra texlive-xetex texlive-langother texlive-binextra
  ```
- **Ubuntu / Debian:**
  ```bash
  sudo apt install texlive-xetex texlive-latex-extra texlive-lang-other latexmk
  ```
- **Windows / macOS:** Cài đặt [TeX Live](https://www.tug.org/texlive/) hoặc [MiKTeX](https://miktex.org/).

## 3. Cách biên dịch ra file PDF ở thư mục ngoài

### Cách 1: Biên dịch bằng dòng lệnh (Terminal)

**Giữ file tạm trong `build/` và xuất `main.pdf` ra ngoài thư mục gốc (Khuyên dùng):**

```bash
latexmk -xelatex -interaction=nonstopmode -outdir=build main.tex && cp build/main.pdf .
```

**Hoặc biên dịch trực tiếp toàn bộ ở thư mục ngoài (không dùng thư mục `build/`):**

```bash
latexmk -xelatex -interaction=nonstopmode main.tex
```

Để dọn dẹp các file tạm trong thư mục `build/`:

```bash
latexmk -C -outdir=build main.tex
```

### Cách 2: Biên dịch trên VS Code (Extension LaTeX Workshop)

Nếu bạn đang dùng cấu hình lưu file tạm vào `build/` và copy `main.pdf` ra ngoài cạnh `main.tex`, hãy mở `settings.json` của VS Code (`~/.config/Code/User/settings.json` hoặc `.vscode/settings.json`) và đảm bảo trong `latexmk-to-build` dùng cờ **`"-xelatex"`** (thay vì `"-pdf"`):

```json
{
  "latex-workshop.latex.outDir": "%DIR%/build",
  "latex-workshop.latex.auxDir": "%DIR%/build",
  "latex-workshop.latex.tools": [
    {
      "name": "latexmk-to-build",
      "command": "latexmk",
      "args": [
        "-xelatex",
        "-interaction=nonstopmode",
        "-file-line-error",
        "-outdir=%OUTDIR%",
        "%DOC%"
      ]
    },
    {
      "name": "copy-pdf-next-to-tex",
      "command": "cp",
      "args": [
        "%OUTDIR%/%DOCFILE%.pdf",
        "%DIR%/%DOCFILE%.pdf"
      ]
    }
  ],
  "latex-workshop.latex.recipes": [
    {
      "name": "Build to build and copy PDF",
      "tools": [
        "latexmk-to-build",
        "copy-pdf-next-to-tex"
      ]
    }
  ]
}
```

## 4. Lưu ý khi sử dụng

1. **Thông tin trang bìa (`main.tex`):**
   - Cập nhật `\coursename`, `\reportname`, `\reporttitle`, `\studentname`, `\teachername`.
   - Không để trống `\reportname` nếu giữ lệnh xuống dòng `\\[0.5cm]` phía trước nó trên trang bìa (sẽ gây lỗi `There's no line here to end`).
2. **Tài liệu tham khảo (`citations.bib`):**
   - Khi chưa có trích dẫn `\cite{...}` nào trong bài, nên comment (`%`) hai dòng `\bibliographystyle{plain}` và `\bibliography{citations}` ở cuối `main.tex` để tránh `bibtex` báo lỗi file rỗng.
   - Khi có sử dụng trích dẫn, bỏ comment hai dòng trên và thêm mục BibTeX vào `citations.bib`.
