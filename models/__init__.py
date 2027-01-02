"""
网络入侵检测模型包

包含各种各样的网络入侵检测模型，为评估器与测试器提供统一的模型训练、保存、载入接口
"""

from .kitsune import Kitsune

__all__ = ["Kitsune"]
