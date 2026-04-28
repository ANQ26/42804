#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
配置管理工具
"""

import os
import yaml


def load_config(config_path='config.yaml'):
    """加载配置文件
    
    Args:
        config_path: 配置文件路径
        
    Returns:
        dict: 配置字典
    """
    if not os.path.exists(config_path):
        raise FileNotFoundError(f"配置文件不存在: {config_path}")
    
    with open(config_path, 'r', encoding='utf-8') as f:
        try:
            config = yaml.safe_load(f)
            return config or {}
        except yaml.YAMLError as e:
            raise ValueError(f"配置文件格式错误: {str(e)}")


def save_config(config, config_path='config.yaml'):
    """保存配置到文件
    
    Args:
        config: 配置字典
        config_path: 配置文件路径
    """
    with open(config_path, 'w', encoding='utf-8') as f:
        yaml.dump(config, f, allow_unicode=True, default_flow_style=False)


def get_config_value(config, key_path, default=None):
    """获取配置值，支持嵌套路径
    
    Args:
        config: 配置字典
        key_path: 键路径，用点分隔，如 'detection.fatigue.eye_closed_frames'
        default: 默认值
        
    Returns:
        配置值或默认值
    """
    keys = key_path.split('.')
    value = config
    
    for key in keys:
        if isinstance(value, dict) and key in value:
            value = value[key]
        else:
            return default
    
    return value
