#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
ddddocr 验证码识别启动器
用法: python run_ddddocr.py <验证码图片路径> [-d]
  <验证码图片路径>  图形验证码图片（png/jpg/bmp/webp/gif 均可）
  -d                目标检测模式（识别图片中多个验证码/滑块位置，可选）
输出: 识别出的验证码文本（打印到 stdout）
前置: ddddocr 源码目录在本文件同级（tools/dddddocr），依赖 onnxruntime/numpy/PIL 已安装
"""
import sys
import os

_HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, _HERE)


def main():
    if len(sys.argv) < 2:
        print("用法: python run_ddddocr.py <验证码图片路径> [-d]", file=sys.stderr)
        sys.exit(2)
    img_path = sys.argv[1]
    use_det = "-d" in sys.argv[2:]
    if not os.path.isfile(img_path):
        print("错误: 图片不存在: %s" % img_path, file=sys.stderr)
        sys.exit(2)

    import ddddocr

    try:
        ocr = ddddocr.DdddOcr(show_ad=False)
    except TypeError:
        ocr = ddddocr.DdddOcr()

    with open(img_path, "rb") as f:
        image = f.read()

    if use_det:
        try:
            det = ddddocr.DdddOcr(det=False, show_ad=False)
        except TypeError:
            det = ddddocr.DdddOcr(det=False)
        bboxes = det.detection(image)
        print("bboxes=%r" % (bboxes,))
        return

    result = ocr.classification(image)
    print(result)


if __name__ == "__main__":
    main()
