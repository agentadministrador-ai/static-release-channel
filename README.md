# RX Noticias — artefacto público de despliegue

Este repositorio contiene únicamente el sitio estático generado y su validador público.

- `site/`: directorio que Cloudflare Pages debe publicar.
- `tools/validate_deploy.py`: validación fail-closed del artefacto.
- `tests/`: pruebas del validador.

No se edita contenido directamente aquí. Cada actualización debe llegar mediante pull request, superar `Validar artefacto público` y obtener la autorización editorial requerida por la protección de `main`.

Configuración prevista de Cloudflare Pages:

- Production branch: `main`
- Build command: `python tools/validate_deploy.py .`
- Build output directory: `site`

`sitemap-news.xml` contiene únicamente el artículo con fecha de publicación más reciente.
