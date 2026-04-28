#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
后台管理系统 - 安全增强版
功能：JWT令牌刷新机制、参数校验、请求频率限制、路径安全、统一UTC时间、细化异常处理
"""

import os
import sys
import json
import traceback
import secrets
import re
from datetime import datetime, timezone, timedelta
from functools import wraps
from typing import Optional, Dict, Any, Tuple
import uuid

from flask import Flask, request, jsonify, send_from_directory, g
from flask_cors import CORS
import jwt

# 添加项目根目录到路径
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from utils.config import load_config
from utils.security import (
    PasswordSecurity,
    ParameterValidator,
    RateLimiter,
    PathSecurity,
    DateTimeUtil,
    JWTManager,
    get_password_security
)
from services.storage_service import StorageService


class SecureAdminServer:
    """安全增强的后台管理服务器"""
    
    # 错误码定义
    ERROR_CODES = {
        'SUCCESS': 0,
        'INVALID_PARAMS': 1001,
        'AUTH_FAILED': 1002,
        'TOKEN_EXPIRED': 1003,
        'TOKEN_INVALID': 1004,
        'ACCESS_DENIED': 1005,
        'RATE_LIMITED': 1006,
        'NOT_FOUND': 1007,
        'SERVER_ERROR': 1008,
        'PASSWORD_WEAK': 1009,
        'USER_LOCKED': 1010,
    }
    
    def __init__(self, config_path='config.yaml'):
        """初始化安全管理服务器
        
        Args:
            config_path: 配置文件路径
        """
        self.config = load_config(config_path)
        
        # 获取配置
        self.admin_config = self.config.get('admin', {})
        self.storage_config = self.config.get('storage', {})
        self.security_config = self.config.get('security', {})
        
        # 服务器配置
        self.host = self.admin_config.get('host', '0.0.0.0')
        self.port = self.admin_config.get('port', 5000)
        
        # JWT配置
        jwt_config = self.security_config.get('jwt', {})
        self.jwt_secret_key = os.getenv('JWT_SECRET_KEY') or jwt_config.get(
            'secret_key', 'driver_monitor_jwt_secure_key_2024'
        )
        self.access_token_expiry = jwt_config.get('access_token_expiry', 1)  # 小时
        self.refresh_token_expiry = jwt_config.get('refresh_token_expiry', 168)  # 小时（7天）
        self.jwt_algorithm = jwt_config.get('algorithm', 'HS256')
        
        # 频率限制配置
        rate_limit_config = self.security_config.get('rate_limit', {})
        
        # 登录频率限制：5次/分钟
        login_limit = rate_limit_config.get('login', {})
        self.login_limiter = RateLimiter(
            max_requests=login_limit.get('max_requests', 5),
            window_seconds=login_limit.get('window_seconds', 60)
        )
        
        # 通用接口频率限制：100次/分钟
        general_limit = rate_limit_config.get('general', {})
        self.general_limiter = RateLimiter(
            max_requests=general_limit.get('max_requests', 100),
            window_seconds=general_limit.get('window_seconds', 60)
        )
        
        # 管理员接口频率限制：50次/分钟
        admin_limit = rate_limit_config.get('admin', {})
        self.admin_limiter = RateLimiter(
            max_requests=admin_limit.get('max_requests', 50),
            window_seconds=admin_limit.get('window_seconds', 60)
        )
        
        # 初始化服务
        self.storage_service = StorageService(self.storage_config)
        self.password_security = get_password_security()
        self.jwt_manager = JWTManager(
            secret_key=self.jwt_secret_key,
            access_expiry_hours=self.access_token_expiry,
            refresh_expiry_hours=self.refresh_token_expiry
        )
        
        # 创建Flask应用
        self.app = Flask(__name__)
        self.app.config['SECRET_KEY'] = self.jwt_secret_key
        self.app.config['JSON_AS_ASCII'] = False
        
        # 启用CORS
        CORS(self.app, supports_credentials=True, origins="*")
        
        # 注册请求钩子
        self._register_hooks()
        
        # 注册路由
        self._register_routes()
        
        # 记录启动日志
        self._log_event(
            'INFO',
            'SecureAdminServer',
            '安全增强的后台管理系统初始化完成',
            {
                'host': self.host,
                'port': self.port,
                'jwt_access_expiry_hours': self.access_token_expiry,
                'jwt_refresh_expiry_hours': self.refresh_token_expiry
            }
        )
    
    def _log_event(self, log_level: str, module: str, message: str,
                   details: Optional[Dict[str, Any]] = None,
                   user_id: Optional[int] = None,
                   ip_address: Optional[str] = None):
        """记录事件到数据库
        
        Args:
            log_level: 日志级别
            module: 模块名称
            message: 消息
            details: 详情
            user_id: 用户ID
            ip_address: IP地址
        """
        try:
            self.storage_service.log_event(
                log_level=log_level,
                module=module,
                message=message,
                details=details,
                user_id=user_id,
                ip_address=ip_address
            )
        except Exception:
            pass  # 日志记录失败不影响主流程
    
    def _get_request_id(self) -> str:
        """生成请求ID
        
        Returns:
            str: 唯一请求ID
        """
        return str(uuid.uuid4())
    
    def _get_client_ip(self) -> str:
        """获取客户端IP地址
        
        Returns:
            str: IP地址
        """
        # 尝试从代理头获取
        forwarded_for = request.headers.get('X-Forwarded-For')
        if forwarded_for:
            # 可能是多个IP，取第一个
            return forwarded_for.split(',')[0].strip()
        
        # 尝试从其他头获取
        real_ip = request.headers.get('X-Real-IP')
        if real_ip:
            return real_ip
        
        # 使用Flask的remote_addr
        return request.remote_addr or 'unknown'
    
    def _build_response(self, success: bool = True, 
                        message: str = '操作成功',
                        data: Optional[Any] = None,
                        error_code: int = 0,
                        status_code: int = 200) -> Tuple[Any, int]:
        """构建标准响应
        
        Args:
            success: 是否成功
            message: 消息
            data: 数据
            error_code: 错误码
            status_code: HTTP状态码
            
        Returns:
            tuple: (响应体, 状态码)
        """
        response = {
            'success': success,
            'message': message,
            'error_code': error_code,
            'timestamp': DateTimeUtil.now_iso(),
            'request_id': getattr(g, 'request_id', None)
        }
        
        if data is not None:
            response['data'] = data
        
        return jsonify(response), status_code
    
    def _register_hooks(self):
        """注册请求钩子"""
        
        @self.app.before_request
        def before_request():
            """请求前处理"""
            # 设置请求ID
            g.request_id = self._get_request_id()
            g.start_time = datetime.now(timezone.utc)
            g.client_ip = self._get_client_ip()
        
        @self.app.after_request
        def after_request(response):
            """请求后处理"""
            try:
                # 计算处理时间
                if hasattr(g, 'start_time'):
                    duration = (datetime.now(timezone.utc) - g.start_time).total_seconds() * 1000
                    response.headers['X-Request-Duration'] = f'{duration:.2f}ms'
                
                # 添加安全头
                response.headers['X-Content-Type-Options'] = 'nosniff'
                response.headers['X-Frame-Options'] = 'DENY'
                response.headers['X-XSS-Protection'] = '1; mode=block'
                
                # 添加请求ID
                if hasattr(g, 'request_id'):
                    response.headers['X-Request-ID'] = g.request_id
                    
            except Exception:
                pass
            
            return response
        
        @self.app.errorhandler(Exception)
        def handle_exception(e):
            """全局异常处理"""
            request_id = getattr(g, 'request_id', 'unknown')
            client_ip = getattr(g, 'client_ip', 'unknown')
            
            # 记录详细错误日志
            self._log_event(
                'ERROR',
                'ExceptionHandler',
                f'未处理的异常: {type(e).__name__}',
                {
                    'error_type': type(e).__name__,
                    'error_message': str(e),
                    'traceback': traceback.format_exc(),
                    'endpoint': request.endpoint,
                    'method': request.method,
                    'path': request.path
                },
                ip_address=client_ip
            )
            
            # 返回通用错误响应（不暴露详细错误信息）
            return self._build_response(
                success=False,
                message='服务器内部错误，请稍后重试',
                error_code=self.ERROR_CODES['SERVER_ERROR'],
                status_code=500
            )
        
        @self.app.errorhandler(404)
        def handle_404(e):
            """处理404错误"""
            return self._build_response(
                success=False,
                message='请求的资源不存在',
                error_code=self.ERROR_CODES['NOT_FOUND'],
                status_code=404
            )
        
        @self.app.errorhandler(400)
        def handle_400(e):
            """处理400错误"""
            return self._build_response(
                success=False,
                message='请求参数错误',
                error_code=self.ERROR_CODES['INVALID_PARAMS'],
                status_code=400
            )
    
    def _rate_limit_decorator(self, limiter: RateLimiter, 
                              get_identifier=None):
        """频率限制装饰器工厂
        
        Args:
            limiter: 频率限制器
            get_identifier: 获取标识符的函数
            
        Returns:
            decorator: 装饰器
        """
        def decorator(f):
            @wraps(f)
            def decorated(*args, **kwargs):
                # 获取标识符（默认使用客户端IP）
                if get_identifier:
                    identifier = get_identifier()
                else:
                    identifier = self._get_client_ip()
                
                # 检查频率限制
                allowed, current_count, remaining = limiter.check_and_increment(identifier)
                
                if not allowed:
                    self._log_event(
                        'WARNING',
                        'RateLimiter',
                        f'请求被频率限制',
                        {
                            'identifier': identifier,
                            'endpoint': request.endpoint,
                            'method': request.method,
                            'current_count': current_count
                        },
                        ip_address=self._get_client_ip()
                    )
                    
                    return self._build_response(
                        success=False,
                        message='请求过于频繁，请稍后重试',
                        error_code=self.ERROR_CODES['RATE_LIMITED'],
                        status_code=429
                    )
                
                # 将剩余请求数添加到响应头
                @self.app.after_request
                def add_rate_limit_headers(response):
                    response.headers['X-RateLimit-Limit'] = str(limiter.max_requests)
                    response.headers['X-RateLimit-Remaining'] = str(remaining)
                    return response
                
                return f(*args, **kwargs)
            return decorated
        return decorator
    
    def _auth_decorator(self, require_admin: bool = False):
        """认证装饰器工厂
        
        Args:
            require_admin: 是否需要管理员权限
            
        Returns:
            decorator: 装饰器
        """
        def decorator(f):
            @wraps(f)
            def decorated(*args, **kwargs):
                token = None
                
                # 从请求头获取Token
                if 'Authorization' in request.headers:
                    auth_header = request.headers['Authorization']
                    if auth_header.startswith('Bearer '):
                        token = auth_header.split(' ')[1]
                
                if not token:
                    # 尝试从查询参数获取
                    token = request.args.get('token')
                
                if not token:
                    return self._build_response(
                        success=False,
                        message='缺少认证Token',
                        error_code=self.ERROR_CODES['AUTH_FAILED'],
                        status_code=401
                    )
                
                # 解码并验证Token
                payload, error = self.jwt_manager.decode_token(token)
                
                if error:
                    error_code = self.ERROR_CODES['TOKEN_INVALID']
                    status_code = 401
                    
                    if '过期' in error or 'expired' in error.lower():
                        error_code = self.ERROR_CODES['TOKEN_EXPIRED']
                    
                    # 记录失败的认证尝试
                    self._log_event(
                        'WARNING',
                        'Auth',
                        f'Token验证失败: {error}',
                        {
                            'endpoint': request.endpoint,
                            'method': request.method
                        },
                        ip_address=self._get_client_ip()
                    )
                    
                    return self._build_response(
                        success=False,
                        message=error,
                        error_code=error_code,
                        status_code=status_code
                    )
                
                # 验证令牌类型（必须是访问令牌）
                token_type = payload.get('type')
                if token_type != 'access':
                    return self._build_response(
                        success=False,
                        message='无效的令牌类型',
                        error_code=self.ERROR_CODES['TOKEN_INVALID'],
                        status_code=401
                    )
                
                # 获取用户信息
                user_id = payload.get('user_id')
                if not user_id:
                    return self._build_response(
                        success=False,
                        message='Token缺少用户信息',
                        error_code=self.ERROR_CODES['TOKEN_INVALID'],
                        status_code=401
                    )
                
                # 从数据库获取用户信息
                user = self.storage_service.get_user_by_id(user_id)
                
                if not user:
                    return self._build_response(
                        success=False,
                        message='用户不存在',
                        error_code=self.ERROR_CODES['AUTH_FAILED'],
                        status_code=401
                    )
                
                # 检查用户是否激活
                if not user.get('is_active', True):
                    return self._build_response(
                        success=False,
                        message='账户已被禁用',
                        error_code=self.ERROR_CODES['ACCESS_DENIED'],
                        status_code=403
                    )
                
                # 检查管理员权限
                if require_admin:
                    user_role = user.get('role', 'user')
                    if user_role != 'admin':
                        self._log_event(
                            'WARNING',
                            'Auth',
                            f'非管理员用户尝试访问管理员接口',
                            {
                                'user_id': user_id,
                                'username': user.get('username'),
                                'endpoint': request.endpoint
                            },
                            ip_address=self._get_client_ip()
                        )
                        
                        return self._build_response(
                            success=False,
                            message='需要管理员权限',
                            error_code=self.ERROR_CODES['ACCESS_DENIED'],
                            status_code=403
                        )
                
                # 将用户信息存储到g对象
                g.current_user = user
                g.token_payload = payload
                
                return f(*args, **kwargs)
            return decorated
        return decorator
    
    def _register_routes(self):
        """注册API路由"""
        
        # ==================== 健康检查 ====================
        
        @self.app.route('/health', methods=['GET'])
        @self._rate_limit_decorator(self.general_limiter)
        def health_check():
            """健康检查接口"""
            return self._build_response(
                success=True,
                message='服务运行正常',
                data={
                    'status': 'healthy',
                    'timestamp': DateTimeUtil.now_iso()
                }
            )
        
        @self.app.route('/api/health', methods=['GET'])
        @self._rate_limit_decorator(self.general_limiter)
        def api_health_check():
            """API健康检查"""
            return self._build_response(
                success=True,
                message='API服务运行正常'
            )
        
        # ==================== 认证相关 ====================
        
        @self.app.route('/api/auth/login', methods=['POST'])
        @self._rate_limit_decorator(self.login_limiter)
        def login():
            """用户登录
            
            请求体:
                username: 用户名
                password: 密码
            """
            try:
                # 获取请求数据
                if not request.is_json:
                    return self._build_response(
                        success=False,
                        message='请求必须是JSON格式',
                        error_code=self.ERROR_CODES['INVALID_PARAMS'],
                        status_code=400
                    )
                
                data = request.get_json()
                username = data.get('username', '')
                password = data.get('password', '')
                
                # 参数校验
                if not username or not isinstance(username, str):
                    return self._build_response(
                        success=False,
                        message='用户名不能为空',
                        error_code=self.ERROR_CODES['INVALID_PARAMS'],
                        status_code=400
                    )
                
                if not password or not isinstance(password, str):
                    return self._build_response(
                        success=False,
                        message='密码不能为空',
                        error_code=self.ERROR_CODES['INVALID_PARAMS'],
                        status_code=400
                    )
                
                # 清理输入
                username = username.strip()
                client_ip = self._get_client_ip()
                user_agent = request.headers.get('User-Agent', '')
                
                # 验证用户
                user, message = self.storage_service.verify_user(
                    username=username,
                    password=password,
                    ip_address=client_ip
                )
                
                if not user:
                    # 检查是否是账户锁定
                    if '锁定' in message:
                        return self._build_response(
                            success=False,
                            message=message,
                            error_code=self.ERROR_CODES['USER_LOCKED'],
                            status_code=403
                        )
                    
                    return self._build_response(
                        success=False,
                        message=message,
                        error_code=self.ERROR_CODES['AUTH_FAILED'],
                        status_code=401
                    )
                
                # 生成令牌对
                token_pair = self.jwt_manager.create_token_pair(
                    user_id=user['id'],
                    username=user['username'],
                    role=user['role']
                )
                
                # 保存刷新令牌到数据库
                refresh_expires_at = DateTimeUtil.now_utc() + timedelta(
                    hours=self.refresh_token_expiry
                )
                
                self.storage_service.save_refresh_token(
                    user_id=user['id'],
                    token_jti=token_pair['refresh_jti'],
                    expires_at=refresh_expires_at,
                    ip_address=client_ip,
                    user_agent=user_agent
                )
                
                # 记录登录成功日志
                self._log_event(
                    'INFO',
                    'Auth',
                    f'用户登录成功: {username}',
                    {
                        'user_id': user['id'],
                        'username': username,
                        'role': user['role']
                    },
                    user_id=user['id'],
                    ip_address=client_ip
                )
                
                # 准备响应数据
                response_data = {
                    'access_token': token_pair['access_token'],
                    'refresh_token': token_pair['refresh_token'],
                    'token_type': 'Bearer',
                    'expires_in': token_pair['access_expires_in'],
                    'user': {
                        'id': user['id'],
                        'username': user['username'],
                        'role': user['role'],
                        'email': user.get('email'),
                        'phone': user.get('phone'),
                        'last_login_at': user.get('last_login_at')
                    }
                }
                
                return self._build_response(
                    success=True,
                    message='登录成功',
                    data=response_data
                )
                
            except Exception as e:
                self._log_event(
                    'ERROR',
                    'Auth',
                    f'登录处理异常',
                    {
                        'error_type': type(e).__name__,
                        'error_message': str(e),
                        'traceback': traceback.format_exc()
                    },
                    ip_address=self._get_client_ip()
                )
                
                return self._build_response(
                    success=False,
                    message='登录失败，请稍后重试',
                    error_code=self.ERROR_CODES['SERVER_ERROR'],
                    status_code=500
                )
        
        @self.app.route('/api/auth/refresh', methods=['POST'])
        @self._rate_limit_decorator(self.general_limiter)
        def refresh_token():
            """刷新访问令牌
            
            使用刷新令牌获取新的访问令牌
            
            请求体:
                refresh_token: 刷新令牌
            """
            try:
                if not request.is_json:
                    return self._build_response(
                        success=False,
                        message='请求必须是JSON格式',
                        error_code=self.ERROR_CODES['INVALID_PARAMS'],
                        status_code=400
                    )
                
                data = request.get_json()
                refresh_token = data.get('refresh_token', '')
                
                if not refresh_token:
                    return self._build_response(
                        success=False,
                        message='缺少刷新令牌',
                        error_code=self.ERROR_CODES['INVALID_PARAMS'],
                        status_code=400
                    )
                
                # 解码刷新令牌
                payload, error = self.jwt_manager.decode_token(refresh_token)
                
                if error:
                    return self._build_response(
                        success=False,
                        message=f'刷新令牌无效: {error}',
                        error_code=self.ERROR_CODES['TOKEN_INVALID'],
                        status_code=401
                    )
                
                # 验证令牌类型
                token_type = payload.get('type')
                if token_type != 'refresh':
                    return self._build_response(
                        success=False,
                        message='需要刷新令牌',
                        error_code=self.ERROR_CODES['TOKEN_INVALID'],
                        status_code=401
                    )
                
                # 检查令牌是否在数据库中有效（未被撤销）
                token_jti = payload.get('jti')
                user_id = payload.get('user_id')
                
                is_valid, token_info = self.storage_service.is_refresh_token_valid(token_jti)
                
                if not is_valid:
                    self._log_event(
                        'WARNING',
                        'Auth',
                        f'尝试使用已撤销或过期的刷新令牌',
                        {
                            'token_jti': token_jti,
                            'user_id': user_id
                        },
                        ip_address=self._get_client_ip()
                    )
                    
                    return self._build_response(
                        success=False,
                        message='刷新令牌已被撤销或过期',
                        error_code=self.ERROR_CODES['TOKEN_INVALID'],
                        status_code=401
                    )
                
                # 获取用户信息
                user = self.storage_service.get_user_by_id(user_id)
                
                if not user or not user.get('is_active', True):
                    return self._build_response(
                        success=False,
                        message='用户不存在或已被禁用',
                        error_code=self.ERROR_CODES['AUTH_FAILED'],
                        status_code=401
                    )
                
                # 撤销旧的刷新令牌
                self.storage_service.revoke_refresh_token(token_jti)
                
                # 生成新的令牌对
                token_pair = self.jwt_manager.create_token_pair(
                    user_id=user['id'],
                    username=user['username'],
                    role=user['role']
                )
                
                # 保存新的刷新令牌
                refresh_expires_at = DateTimeUtil.now_utc() + timedelta(
                    hours=self.refresh_token_expiry
                )
                
                self.storage_service.save_refresh_token(
                    user_id=user['id'],
                    token_jti=token_pair['refresh_jti'],
                    expires_at=refresh_expires_at,
                    ip_address=self._get_client_ip(),
                    user_agent=request.headers.get('User-Agent', '')
                )
                
                self._log_event(
                    'INFO',
                    'Auth',
                    f'令牌刷新成功',
                    {
                        'user_id': user['id'],
                        'username': user['username']
                    },
                    user_id=user['id'],
                    ip_address=self._get_client_ip()
                )
                
                return self._build_response(
                    success=True,
                    message='令牌刷新成功',
                    data={
                        'access_token': token_pair['access_token'],
                        'refresh_token': token_pair['refresh_token'],
                        'token_type': 'Bearer',
                        'expires_in': token_pair['access_expires_in']
                    }
                )
                
            except Exception as e:
                self._log_event(
                    'ERROR',
                    'Auth',
                    f'令牌刷新处理异常',
                    {
                        'error_type': type(e).__name__,
                        'error_message': str(e)
                    },
                    ip_address=self._get_client_ip()
                )
                
                return self._build_response(
                    success=False,
                    message='令牌刷新失败，请稍后重试',
                    error_code=self.ERROR_CODES['SERVER_ERROR'],
                    status_code=500
                )
        
        @self.app.route('/api/auth/logout', methods=['POST'])
        @self._auth_decorator(require_admin=False)
        def logout():
            """用户登出
            
            撤销当前的访问令牌（可选）和刷新令牌
            """
            try:
                current_user = g.current_user
                client_ip = self._get_client_ip()
                
                # 撤销刷新令牌（如果提供了）
                if request.is_json:
                    data = request.get_json()
                    refresh_token = data.get('refresh_token')
                    
                    if refresh_token:
                        payload, _ = self.jwt_manager.decode_token(refresh_token, verify_exp=False)
                        if payload:
                            token_jti = payload.get('jti')
                            if token_jti:
                                self.storage_service.revoke_refresh_token(token_jti)
                
                # 记录登出日志
                self._log_event(
                    'INFO',
                    'Auth',
                    f'用户登出: {current_user.get("username")}',
                    {
                        'user_id': current_user.get('id')
                    },
                    user_id=current_user.get('id'),
                    ip_address=client_ip
                )
                
                return self._build_response(
                    success=True,
                    message='登出成功'
                )
                
            except Exception as e:
                self._log_event(
                    'ERROR',
                    'Auth',
                    f'登出处理异常',
                    {'error': str(e)},
                    ip_address=self._get_client_ip()
                )
                
                return self._build_response(
                    success=True,
                    message='登出成功'
                )
        
        @self.app.route('/api/auth/change-password', methods=['POST'])
        @self._auth_decorator(require_admin=False)
        def change_password():
            """修改密码
            
            请求体:
                old_password: 旧密码
                new_password: 新密码
            """
            try:
                current_user = g.current_user
                client_ip = self._get_client_ip()
                
                if not request.is_json:
                    return self._build_response(
                        success=False,
                        message='请求必须是JSON格式',
                        error_code=self.ERROR_CODES['INVALID_PARAMS'],
                        status_code=400
                    )
                
                data = request.get_json()
                old_password = data.get('old_password', '')
                new_password = data.get('new_password', '')
                
                # 参数校验
                if not old_password or not new_password:
                    return self._build_response(
                        success=False,
                        message='旧密码和新密码不能为空',
                        error_code=self.ERROR_CODES['INVALID_PARAMS'],
                        status_code=400
                    )
                
                # 验证新密码强度
                is_valid, error_msg = self.password_security.validate_password_strength(new_password)
                if not is_valid:
                    return self._build_response(
                        success=False,
                        message=f'新密码强度不足: {error_msg}',
                        error_code=self.ERROR_CODES['PASSWORD_WEAK'],
                        status_code=400
                    )
                
                # 验证旧密码
                # 需要重新从数据库获取用户以获取密码哈希
                user_full = self.storage_service.get_user(current_user['username'])
                
                # 这里需要特殊处理：StorageService.get_user不返回密码哈希
                # 我们通过verify_user来间接验证
                user_verify, msg = self.storage_service.verify_user(
                    username=current_user['username'],
                    password=old_password,
                    ip_address=client_ip
                )
                
                if not user_verify:
                    return self._build_response(
                        success=False,
                        message='旧密码错误',
                        error_code=self.ERROR_CODES['AUTH_FAILED'],
                        status_code=400
                    )
                
                # 更新密码
                success, message = self.storage_service.update_user(
                    user_id=current_user['id'],
                    updates={'password': new_password},
                    updated_by=current_user['id']
                )
                
                if not success:
                    return self._build_response(
                        success=False,
                        message=message,
                        error_code=self.ERROR_CODES['SERVER_ERROR'],
                        status_code=500
                    )
                
                self._log_event(
                    'INFO',
                    'Auth',
                    f'用户修改密码成功',
                    {
                        'user_id': current_user['id'],
                        'username': current_user['username']
                    },
                    user_id=current_user['id'],
                    ip_address=client_ip
                )
                
                return self._build_response(
                    success=True,
                    message='密码修改成功'
                )
                
            except Exception as e:
                self._log_event(
                    'ERROR',
                    'Auth',
                    f'修改密码处理异常',
                    {'error': str(e)},
                    ip_address=self._get_client_ip()
                )
                
                return self._build_response(
                    success=False,
                    message='修改密码失败，请稍后重试',
                    error_code=self.ERROR_CODES['SERVER_ERROR'],
                    status_code=500
                )
        
        # ==================== 用户管理（管理员权限） ====================
        
        @self.app.route('/api/users', methods=['GET'])
        @self._auth_decorator(require_admin=True)
        @self._rate_limit_decorator(self.admin_limiter)
        def get_users():
            """获取用户列表（管理员）
            
            查询参数:
                page: 页码（默认1）
                limit: 每页数量（默认20）
            """
            try:
                # 参数校验
                page_valid, page_err, page = ParameterValidator.validate_integer(
                    request.args.get('page', 1),
                    min_value=1,
                    allow_none=True
                )
                if not page_valid:
                    page = 1
                
                limit_valid, limit_err, limit = ParameterValidator.validate_integer(
                    request.args.get('limit', 20),
                    min_value=1,
                    max_value=100,
                    allow_none=True
                )
                if not limit_valid:
                    limit = 20
                
                offset = (page - 1) * limit
                
                users = self.storage_service.get_all_users(
                    limit=limit,
                    offset=offset
                )
                
                return self._build_response(
                    success=True,
                    message='获取用户列表成功',
                    data={
                        'users': users,
                        'page': page,
                        'limit': limit
                    }
                )
                
            except Exception as e:
                self._log_event(
                    'ERROR',
                    'UserManagement',
                    f'获取用户列表失败',
                    {'error': str(e)},
                    user_id=g.current_user.get('id'),
                    ip_address=self._get_client_ip()
                )
                
                return self._build_response(
                    success=False,
                    message='获取用户列表失败',
                    error_code=self.ERROR_CODES['SERVER_ERROR'],
                    status_code=500
                )
        
        @self.app.route('/api/users', methods=['POST'])
        @self._auth_decorator(require_admin=True)
        @self._rate_limit_decorator(self.admin_limiter)
        def create_user():
            """创建用户（管理员）
            
            请求体:
                username: 用户名
                password: 密码
                role: 角色（user或admin）
                email: 邮箱（可选）
                phone: 电话（可选）
            """
            try:
                current_user = g.current_user
                client_ip = self._get_client_ip()
                
                if not request.is_json:
                    return self._build_response(
                        success=False,
                        message='请求必须是JSON格式',
                        error_code=self.ERROR_CODES['INVALID_PARAMS'],
                        status_code=400
                    )
                
                data = request.get_json()
                username = data.get('username', '').strip()
                password = data.get('password', '')
                role = data.get('role', 'user')
                email = data.get('email', '').strip() or None
                phone = data.get('phone', '').strip() or None
                
                # 参数校验
                if not username:
                    return self._build_response(
                        success=False,
                        message='用户名不能为空',
                        error_code=self.ERROR_CODES['INVALID_PARAMS'],
                        status_code=400
                    )
                
                # 用户名格式校验
                if not re.match(r'^[a-zA-Z0-9_]{3,32}$', username):
                    return self._build_response(
                        success=False,
                        message='用户名格式不正确，只能包含字母、数字和下划线，长度3-32位',
                        error_code=self.ERROR_CODES['INVALID_PARAMS'],
                        status_code=400
                    )
                
                if not password:
                    return self._build_response(
                        success=False,
                        message='密码不能为空',
                        error_code=self.ERROR_CODES['INVALID_PARAMS'],
                        status_code=400
                    )
                
                # 角色校验
                if role not in ['user', 'admin']:
                    return self._build_response(
                        success=False,
                        message='无效的角色',
                        error_code=self.ERROR_CODES['INVALID_PARAMS'],
                        status_code=400
                    )
                
                # 邮箱校验（如果提供）
                if email:
                    is_valid, email_err = ParameterValidator.validate_email(email)
                    if not is_valid:
                        return self._build_response(
                            success=False,
                            message=f'邮箱格式不正确: {email_err}',
                            error_code=self.ERROR_CODES['INVALID_PARAMS'],
                            status_code=400
                        )
                
                # 手机号校验（如果提供）
                if phone:
                    is_valid, phone_err = ParameterValidator.validate_phone(phone)
                    if not is_valid:
                        return self._build_response(
                            success=False,
                            message=f'手机号格式不正确: {phone_err}',
                            error_code=self.ERROR_CODES['INVALID_PARAMS'],
                            status_code=400
                        )
                
                # 密码强度校验
                is_valid, pwd_err = self.password_security.validate_password_strength(password)
                if not is_valid:
                    return self._build_response(
                        success=False,
                        message=f'密码强度不足: {pwd_err}',
                        error_code=self.ERROR_CODES['PASSWORD_WEAK'],
                        status_code=400
                    )
                
                # 创建用户
                user_id, message = self.storage_service.create_user(
                    username=username,
                    password=password,
                    role=role,
                    email=email,
                    phone=phone,
                    created_by=current_user.get('id')
                )
                
                if not user_id:
                    return self._build_response(
                        success=False,
                        message=message,
                        error_code=self.ERROR_CODES['SERVER_ERROR'],
                        status_code=400
                    )
                
                return self._build_response(
                    success=True,
                    message='用户创建成功',
                    data={'user_id': user_id}
                )
                
            except Exception as e:
                self._log_event(
                    'ERROR',
                    'UserManagement',
                    f'创建用户失败',
                    {'error': str(e)},
                    user_id=g.current_user.get('id'),
                    ip_address=self._get_client_ip()
                )
                
                return self._build_response(
                    success=False,
                    message='创建用户失败',
                    error_code=self.ERROR_CODES['SERVER_ERROR'],
                    status_code=500
                )
        
        @self.app.route('/api/users/<int:user_id>', methods=['PUT'])
        @self._auth_decorator(require_admin=True)
        @self._rate_limit_decorator(self.admin_limiter)
        def update_user(user_id):
            """更新用户信息（管理员）
            
            请求体:
                email: 邮箱（可选）
                phone: 电话（可选）
                role: 角色（可选）
                is_active: 是否激活（可选）
                password: 新密码（可选）
            """
            try:
                current_user = g.current_user
                client_ip = self._get_client_ip()
                
                if not request.is_json:
                    return self._build_response(
                        success=False,
                        message='请求必须是JSON格式',
                        error_code=self.ERROR_CODES['INVALID_PARAMS'],
                        status_code=400
                    )
                
                data = request.get_json()
                updates = {}
                
                # 处理邮箱更新
                if 'email' in data:
                    email = data['email'].strip() if data['email'] else None
                    if email:
                        is_valid, email_err = ParameterValidator.validate_email(email)
                        if not is_valid:
                            return self._build_response(
                                success=False,
                                message=f'邮箱格式不正确: {email_err}',
                                error_code=self.ERROR_CODES['INVALID_PARAMS'],
                                status_code=400
                            )
                    updates['email'] = email
                
                # 处理电话更新
                if 'phone' in data:
                    phone = data['phone'].strip() if data['phone'] else None
                    if phone:
                        is_valid, phone_err = ParameterValidator.validate_phone(phone)
                        if not is_valid:
                            return self._build_response(
                                success=False,
                                message=f'手机号格式不正确: {phone_err}',
                                error_code=self.ERROR_CODES['INVALID_PARAMS'],
                                status_code=400
                            )
                    updates['phone'] = phone
                
                # 处理角色更新
                if 'role' in data:
                    role = data['role']
                    if role not in ['user', 'admin']:
                        return self._build_response(
                            success=False,
                            message='无效的角色',
                            error_code=self.ERROR_CODES['INVALID_PARAMS'],
                            status_code=400
                        )
                    updates['role'] = role
                
                # 处理激活状态更新
                if 'is_active' in data:
                    is_valid, _, is_active = ParameterValidator.validate_boolean(
                        data['is_active'],
                        allow_none=False
                    )
                    if not is_valid:
                        return self._build_response(
                            success=False,
                            message='is_active必须是布尔值',
                            error_code=self.ERROR_CODES['INVALID_PARAMS'],
                            status_code=400
                        )
                    updates['is_active'] = is_active
                
                # 处理密码更新
                if 'password' in data and data['password']:
                    password = data['password']
                    is_valid, pwd_err = self.password_security.validate_password_strength(password)
                    if not is_valid:
                        return self._build_response(
                            success=False,
                            message=f'密码强度不足: {pwd_err}',
                            error_code=self.ERROR_CODES['PASSWORD_WEAK'],
                            status_code=400
                        )
                    updates['password'] = password
                
                if not updates:
                    return self._build_response(
                        success=False,
                        message='没有要更新的字段',
                        error_code=self.ERROR_CODES['INVALID_PARAMS'],
                        status_code=400
                    )
                
                # 更新用户
                success, message = self.storage_service.update_user(
                    user_id=user_id,
                    updates=updates,
                    updated_by=current_user.get('id')
                )
                
                if not success:
                    return self._build_response(
                        success=False,
                        message=message,
                        error_code=self.ERROR_CODES['NOT_FOUND'],
                        status_code=404
                    )
                
                return self._build_response(
                    success=True,
                    message='用户信息更新成功'
                )
                
            except Exception as e:
                self._log_event(
                    'ERROR',
                    'UserManagement',
                    f'更新用户失败 (ID: {user_id})',
                    {'error': str(e)},
                    user_id=g.current_user.get('id'),
                    ip_address=self._get_client_ip()
                )
                
                return self._build_response(
                    success=False,
                    message='更新用户失败',
                    error_code=self.ERROR_CODES['SERVER_ERROR'],
                    status_code=500
                )
        
        # ==================== 告警管理 ====================
        
        @self.app.route('/api/alerts', methods=['GET'])
        @self._auth_decorator(require_admin=False)
        @self._rate_limit_decorator(self.general_limiter)
        def get_alerts():
            """获取告警列表
            
            查询参数:
                page: 页码
                limit: 每页数量
                type: 告警类型过滤
                level: 告警等级过滤
                is_read: 是否已读
                is_handled: 是否已处理
            """
            try:
                # 参数校验
                page_valid, _, page = ParameterValidator.validate_integer(
                    request.args.get('page', 1), min_value=1
                )
                if not page_valid:
                    page = 1
                
                limit_valid, _, limit = ParameterValidator.validate_integer(
                    request.args.get('limit', 20), min_value=1, max_value=100
                )
                if not limit_valid:
                    limit = 20
                
                offset = (page - 1) * limit
                
                # 过滤参数
                alert_type = request.args.get('type')
                alert_level = request.args.get('level')
                
                # 布尔参数
                is_read = None
                if 'is_read' in request.args:
                    _, _, is_read = ParameterValidator.validate_boolean(
                        request.args.get('is_read'), allow_none=True
                    )
                
                is_handled = None
                if 'is_handled' in request.args:
                    _, _, is_handled = ParameterValidator.validate_boolean(
                        request.args.get('is_handled'), allow_none=True
                    )
                
                alerts = self.storage_service.get_alerts(
                    alert_type=alert_type,
                    alert_level=alert_level,
                    is_read=is_read,
                    is_handled=is_handled,
                    limit=limit,
                    offset=offset
                )
                
                return self._build_response(
                    success=True,
                    message='获取告警列表成功',
                    data={
                        'alerts': alerts,
                        'page': page,
                        'limit': limit
                    }
                )
                
            except Exception as e:
                self._log_event(
                    'ERROR',
                    'AlertManagement',
                    f'获取告警列表失败',
                    {'error': str(e)},
                    user_id=g.current_user.get('id'),
                    ip_address=self._get_client_ip()
                )
                
                return self._build_response(
                    success=False,
                    message='获取告警列表失败',
                    error_code=self.ERROR_CODES['SERVER_ERROR'],
                    status_code=500
                )
        
        @self.app.route('/api/alerts/<int:alert_id>', methods=['GET'])
        @self._auth_decorator(require_admin=False)
        @self._rate_limit_decorator(self.general_limiter)
        def get_alert_detail(alert_id):
            """获取告警详情
            
            Args:
                alert_id: 告警ID
            """
            try:
                alert = self.storage_service.get_alert_by_id(alert_id)
                
                if not alert:
                    return self._build_response(
                        success=False,
                        message='告警记录不存在',
                        error_code=self.ERROR_CODES['NOT_FOUND'],
                        status_code=404
                    )
                
                # 标记为已读
                self.storage_service.update_alert(alert_id, {'is_read': True})
                
                return self._build_response(
                    success=True,
                    message='获取告警详情成功',
                    data=alert
                )
                
            except Exception as e:
                self._log_event(
                    'ERROR',
                    'AlertManagement',
                    f'获取告警详情失败 (ID: {alert_id})',
                    {'error': str(e)},
                    user_id=g.current_user.get('id'),
                    ip_address=self._get_client_ip()
                )
                
                return self._build_response(
                    success=False,
                    message='获取告警详情失败',
                    error_code=self.ERROR_CODES['SERVER_ERROR'],
                    status_code=500
                )
        
        @self.app.route('/api/alerts/<int:alert_id>/handle', methods=['POST'])
        @self._auth_decorator(require_admin=False)
        @self._rate_limit_decorator(self.general_limiter)
        def handle_alert(alert_id):
            """处理告警
            
            请求体:
                notes: 处理备注（可选）
            """
            try:
                current_user = g.current_user
                client_ip = self._get_client_ip()
                
                data = {}
                if request.is_json:
                    data = request.get_json() or {}
                
                notes = data.get('notes', '')
                
                updates = {
                    'is_handled': True,
                    'handled_by': current_user.get('id')
                }
                
                if notes:
                    updates['notes'] = notes
                
                success = self.storage_service.update_alert(alert_id, updates)
                
                if not success:
                    return self._build_response(
                        success=False,
                        message='告警记录不存在',
                        error_code=self.ERROR_CODES['NOT_FOUND'],
                        status_code=404
                    )
                
                self._log_event(
                    'INFO',
                    'AlertManagement',
                    f'告警已处理 (ID: {alert_id})',
                    {
                        'alert_id': alert_id,
                        'notes': notes
                    },
                    user_id=current_user.get('id'),
                    ip_address=client_ip
                )
                
                return self._build_response(
                    success=True,
                    message='告警处理成功'
                )
                
            except Exception as e:
                self._log_event(
                    'ERROR',
                    'AlertManagement',
                    f'处理告警失败 (ID: {alert_id})',
                    {'error': str(e)},
                    user_id=g.current_user.get('id'),
                    ip_address=self._get_client_ip()
                )
                
                return self._build_response(
                    success=False,
                    message='处理告警失败',
                    error_code=self.ERROR_CODES['SERVER_ERROR'],
                    status_code=500
                )
        
        # ==================== 截图服务 ====================
        
        @self.app.route('/api/screenshots/<path:filename>', methods=['GET'])
        @self._auth_decorator(require_admin=False)
        @self._rate_limit_decorator(self.general_limiter)
        def get_screenshot(filename):
            """获取告警截图
            
            安全增强：
            - 防止目录遍历
            - 验证文件扩展名
            - 验证文件存在性
            
            Args:
                filename: 文件名
            """
            try:
                screenshots_path = self.storage_service.screenshots_path
                
                # 安全检查1：防止目录遍历
                if '..' in filename or filename.startswith('/') or filename.startswith('\\'):
                    self._log_event(
                        'WARNING',
                        'FileAccess',
                        f'检测到潜在的目录遍历攻击',
                        {
                            'filename': filename,
                            'path': request.path
                        },
                        user_id=g.current_user.get('id'),
                        ip_address=self._get_client_ip()
                    )
                    
                    return self._build_response(
                        success=False,
                        message='无效的文件路径',
                        error_code=self.ERROR_CODES['INVALID_PARAMS'],
                        status_code=400
                    )
                
                # 安全检查2：验证文件名格式
                is_safe, safe_msg = PathSecurity.is_safe_filename(filename)
                if not is_safe:
                    self._log_event(
                        'WARNING',
                        'FileAccess',
                        f'不安全的文件名请求',
                        {
                            'filename': filename,
                            'reason': safe_msg
                        },
                        user_id=g.current_user.get('id'),
                        ip_address=self._get_client_ip()
                    )
                    
                    return self._build_response(
                        success=False,
                        message=safe_msg,
                        error_code=self.ERROR_CODES['INVALID_PARAMS'],
                        status_code=400
                    )
                
                # 安全检查3：安全拼接路径
                is_safe_join, full_path = PathSecurity.safe_join(
                    screenshots_path, filename
                )
                
                if not is_safe_join:
                    self._log_event(
                        'WARNING',
                        'FileAccess',
                        f'路径拼接失败 - 可能的目录遍历',
                        {
                            'filename': filename,
                            'base_path': screenshots_path
                        },
                        user_id=g.current_user.get('id'),
                        ip_address=self._get_client_ip()
                    )
                    
                    return self._build_response(
                        success=False,
                        message='无效的文件路径',
                        error_code=self.ERROR_CODES['INVALID_PARAMS'],
                        status_code=400
                    )
                
                # 安全检查4：验证文件存在且是文件
                if not os.path.exists(full_path):
                    return self._build_response(
                        success=False,
                        message='文件不存在',
                        error_code=self.ERROR_CODES['NOT_FOUND'],
                        status_code=404
                    )
                
                if not os.path.isfile(full_path):
                    return self._build_response(
                        success=False,
                        message='请求的路径不是文件',
                        error_code=self.ERROR_CODES['INVALID_PARAMS'],
                        status_code=400
                    )
                
                # 记录文件访问日志
                self._log_event(
                    'INFO',
                    'FileAccess',
                    f'访问截图文件',
                    {
                        'filename': filename,
                        'full_path': full_path
                    },
                    user_id=g.current_user.get('id'),
                    ip_address=self._get_client_ip()
                )
                
                # 使用send_from_directory安全地发送文件
                return send_from_directory(
                    os.path.abspath(screenshots_path),
                    filename,
                    as_attachment=False
                )
                
            except Exception as e:
                self._log_event(
                    'ERROR',
                    'FileAccess',
                    f'获取截图失败',
                    {
                        'filename': filename,
                        'error': str(e)
                    },
                    user_id=g.current_user.get('id'),
                    ip_address=self._get_client_ip()
                )
                
                return self._build_response(
                    success=False,
                    message='获取截图失败',
                    error_code=self.ERROR_CODES['SERVER_ERROR'],
                    status_code=500
                )
        
        # ==================== 统计数据 ====================
        
        @self.app.route('/api/statistics', methods=['GET'])
        @self._auth_decorator(require_admin=False)
        @self._rate_limit_decorator(self.general_limiter)
        def get_statistics():
            """获取统计数据
            
            查询参数:
                days: 统计天数（默认7天）
            """
            try:
                # 参数校验
                days_valid, _, days = ParameterValidator.validate_integer(
                    request.args.get('days', 7),
                    min_value=1,
                    max_value=365
                )
                if not days_valid:
                    days = 7
                
                end_time = DateTimeUtil.now_utc()
                start_time = end_time - timedelta(days=days)
                
                stats = self.storage_service.get_statistics(
                    start_time=start_time,
                    end_time=end_time
                )
                
                return self._build_response(
                    success=True,
                    message='获取统计数据成功',
                    data=stats
                )
                
            except Exception as e:
                self._log_event(
                    'ERROR',
                    'Statistics',
                    f'获取统计数据失败',
                    {'error': str(e)},
                    user_id=g.current_user.get('id'),
                    ip_address=self._get_client_ip()
                )
                
                return self._build_response(
                    success=False,
                    message='获取统计数据失败',
                    error_code=self.ERROR_CODES['SERVER_ERROR'],
                    status_code=500
                )
        
        # ==================== 系统日志（管理员） ====================
        
        @self.app.route('/api/logs', methods=['GET'])
        @self._auth_decorator(require_admin=True)
        @self._rate_limit_decorator(self.admin_limiter)
        def get_logs():
            """获取系统日志（管理员）
            
            查询参数:
                page: 页码
                limit: 每页数量
                level: 日志级别过滤
                module: 模块过滤
            """
            try:
                # 参数校验
                page_valid, _, page = ParameterValidator.validate_integer(
                    request.args.get('page', 1), min_value=1
                )
                if not page_valid:
                    page = 1
                
                limit_valid, _, limit = ParameterValidator.validate_integer(
                    request.args.get('limit', 20), min_value=1, max_value=100
                )
                if not limit_valid:
                    limit = 20
                
                offset = (page - 1) * limit
                
                log_level = request.args.get('level')
                module = request.args.get('module')
                
                logs = self.storage_service.get_logs(
                    log_level=log_level,
                    module=module,
                    limit=limit,
                    offset=offset
                )
                
                return self._build_response(
                    success=True,
                    message='获取系统日志成功',
                    data={
                        'logs': logs,
                        'page': page,
                        'limit': limit
                    }
                )
                
            except Exception as e:
                self._log_event(
                    'ERROR',
                    'LogManagement',
                    f'获取系统日志失败',
                    {'error': str(e)},
                    user_id=g.current_user.get('id'),
                    ip_address=self._get_client_ip()
                )
                
                return self._build_response(
                    success=False,
                    message='获取系统日志失败',
                    error_code=self.ERROR_CODES['SERVER_ERROR'],
                    status_code=500
                )
        
        # ==================== 系统信息 ====================
        
        @self.app.route('/api/system/info', methods=['GET'])
        @self._auth_decorator(require_admin=False)
        @self._rate_limit_decorator(self.general_limiter)
        def get_system_info():
            """获取系统信息"""
            try:
                info = {
                    'system_name': self.config.get('system', {}).get('name', '危险驾驶行为检测系统'),
                    'version': self.config.get('system', {}).get('version', '2.0.0'),
                    'debug': self.config.get('system', {}).get('debug', False),
                    'database_type': self.storage_config.get('database', {}).get('type', 'sqlite'),
                    'retention_days': self.storage_config.get('retention_days', 30),
                    'security_features': {
                        'jwt_auth': True,
                        'rate_limiting': True,
                        'password_hashing': 'bcrypt',
                        'input_validation': True,
                        'path_security': True
                    }
                }
                
                return self._build_response(
                    success=True,
                    message='获取系统信息成功',
                    data=info
                )
                
            except Exception as e:
                self._log_event(
                    'ERROR',
                    'SystemInfo',
                    f'获取系统信息失败',
                    {'error': str(e)},
                    user_id=g.current_user.get('id'),
                    ip_address=self._get_client_ip()
                )
                
                return self._build_response(
                    success=False,
                    message='获取系统信息失败',
                    error_code=self.ERROR_CODES['SERVER_ERROR'],
                    status_code=500
                )
    
    def run(self, debug: bool = False):
        """启动服务器
        
        Args:
            debug: 是否启用调试模式
        """
        self._log_event(
            'INFO',
            'SecureAdminServer',
            f'安全增强的后台管理服务启动: http://{self.host}:{self.port}',
            {
                'host': self.host,
                'port': self.port,
                'debug': debug
            }
        )
        
        # 生产环境不应该启用debug模式
        if debug:
            self._log_event(
                'WARNING',
                'SecureAdminServer',
                '服务器以调试模式启动，这在生产环境中是不安全的'
            )
        
        self.app.run(
            host=self.host,
            port=self.port,
            debug=debug,
            threaded=True,
            use_reloader=False  # 禁用重载器以避免重复初始化
        )


def main():
    """主函数"""
    import argparse
    
    parser = argparse.ArgumentParser(
        description='危险驾驶行为检测系统 - 安全增强的后台管理服务'
    )
    parser.add_argument('--config', '-c', default='config.yaml',
                       help='配置文件路径')
    parser.add_argument('--port', '-p', type=int, default=None,
                       help='服务端口')
    parser.add_argument('--debug', '-d', action='store_true',
                       help='调试模式（生产环境不推荐）')
    
    args = parser.parse_args()
    
    try:
        server = SecureAdminServer(args.config)
        
        # 如果指定了端口，覆盖配置
        if args.port:
            server.port = args.port
        
        server.run(debug=args.debug)
        
    except Exception as e:
        print(f"启动失败: {str(e)}")
        traceback.print_exc()
        sys.exit(1)


if __name__ == '__main__':
    main()
