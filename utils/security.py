#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
安全工具模块
提供密码哈希、JWT管理、参数校验等安全功能
"""

import os
import re
import secrets
import string
from datetime import datetime, timezone, timedelta
from functools import wraps
from typing import Optional, Tuple, Dict, Any
import hashlib
import hmac

try:
    import bcrypt
    BCRYPT_AVAILABLE = True
except ImportError:
    BCRYPT_AVAILABLE = False
    # 使用werkzeug作为备选
    try:
        from werkzeug.security import generate_password_hash, check_password_hash
        WERKZEUG_AVAILABLE = True
    except ImportError:
        WERKZEUG_AVAILABLE = False

try:
    import jwt
    JWT_AVAILABLE = True
except ImportError:
    JWT_AVAILABLE = False


class PasswordSecurity:
    """密码安全处理类"""
    
    # 密码强度正则
    PASSWORD_MIN_LENGTH = 8
    PASSWORD_MAX_LENGTH = 128
    
    # 密码复杂度要求
    # 至少包含：大小写字母、数字、特殊字符中的3种
    REQUIRED_CATEGORIES = 3
    
    # 特殊字符定义
    SPECIAL_CHARS = '!@#$%^&*()_+-=[]{}|;:,.<>?'
    
    def __init__(self):
        """初始化密码安全处理器"""
        self._check_dependencies()
    
    def _check_dependencies(self):
        """检查依赖库"""
        if not BCRYPT_AVAILABLE and not WERKZEUG_AVAILABLE:
            raise ImportError(
                "需要安装 bcrypt 或 werkzeug 库: "
                "pip install bcrypt 或 pip install werkzeug"
            )
    
    def hash_password(self, password: str) -> str:
        """哈希密码
        
        Args:
            password: 原始密码
            
        Returns:
            str: 哈希后的密码
        """
        if not password or not isinstance(password, str):
            raise ValueError("密码必须是非空字符串")
        
        # 验证密码强度
        is_valid, error = self.validate_password_strength(password)
        if not is_valid:
            raise ValueError(f"密码强度不足: {error}")
        
        if BCRYPT_AVAILABLE:
            # 使用bcrypt
            password_bytes = password.encode('utf-8')
            salt = bcrypt.gensalt(rounds=12)
            hashed = bcrypt.hashpw(password_bytes, salt)
            return hashed.decode('utf-8')
        elif WERKZEUG_AVAILABLE:
            # 使用werkzeug
            return generate_password_hash(password, method='pbkdf2:sha256:100000')
        else:
            # 降级方案（仅用于兼容，不推荐生产环境）
            salt = secrets.token_hex(16)
            hash_obj = hashlib.pbkdf2_hmac(
                'sha256',
                password.encode('utf-8'),
                salt.encode('utf-8'),
                100000
            )
            return f"pbkdf2:{salt}:{hash_obj.hex()}"
    
    def verify_password(self, password: str, hashed_password: str) -> bool:
        """验证密码
        
        Args:
            password: 原始密码
            hashed_password: 哈希后的密码
            
        Returns:
            bool: 密码是否匹配
        """
        if not password or not hashed_password:
            return False
        
        try:
            if BCRYPT_AVAILABLE and hashed_password.startswith('$'):
                # bcrypt格式
                password_bytes = password.encode('utf-8')
                hashed_bytes = hashed_password.encode('utf-8')
                return bcrypt.checkpw(password_bytes, hashed_bytes)
            elif WERKZEUG_AVAILABLE and (hashed_password.startswith('pbkdf2:') or 
                                          hashed_password.startswith('sha256$')):
                # werkzeug格式
                return check_password_hash(hashed_password, password)
            elif hashed_password.startswith('pbkdf2:'):
                # 自定义pbkdf2格式
                parts = hashed_password.split(':')
                if len(parts) == 3:
                    _, salt, stored_hash = parts
                    hash_obj = hashlib.pbkdf2_hmac(
                        'sha256',
                        password.encode('utf-8'),
                        salt.encode('utf-8'),
                        100000
                    )
                    return hmac.compare_digest(hash_obj.hex(), stored_hash)
            
            # 兼容旧的SHA256格式（不推荐，但保持兼容）
            if len(hashed_password) == 64:
                password_hash = hashlib.sha256(password.encode()).hexdigest()
                return hmac.compare_digest(password_hash, hashed_password)
            
            return False
            
        except Exception:
            return False
    
    def validate_password_strength(self, password: str) -> Tuple[bool, str]:
        """验证密码强度
        
        Args:
            password: 密码
            
        Returns:
            tuple: (是否有效, 错误信息)
        """
        # 检查长度
        if len(password) < self.PASSWORD_MIN_LENGTH:
            return False, f"密码长度至少为 {self.PASSWORD_MIN_LENGTH} 个字符"
        
        if len(password) > self.PASSWORD_MAX_LENGTH:
            return False, f"密码长度不能超过 {self.PASSWORD_MAX_LENGTH} 个字符"
        
        # 检查字符类别
        categories = 0
        
        # 小写字母
        if re.search(r'[a-z]', password):
            categories += 1
        
        # 大写字母
        if re.search(r'[A-Z]', password):
            categories += 1
        
        # 数字
        if re.search(r'\d', password):
            categories += 1
        
        # 特殊字符
        if re.search(r'[!@#$%^&*()_+\-=\[\]{}|;:,.<>?]', password):
            categories += 1
        
        if categories < self.REQUIRED_CATEGORIES:
            return False, (
                f"密码必须包含以下至少 {self.REQUIRED_CATEGORIES} 种字符类型: "
                "小写字母、大写字母、数字、特殊字符"
            )
        
        # 检查常见密码模式
        common_patterns = [
            r'123456',
            r'password',
            r'qwerty',
            r'abc123',
            r'admin',
            r'root',
            r'test',
            r'111111',
            r'000000',
            r'aaa',
            r'bbb',
            r'ccc',
        ]
        
        password_lower = password.lower()
        for pattern in common_patterns:
            if pattern in password_lower:
                return False, "密码包含常见的弱密码模式，请使用更复杂的密码"
        
        # 检查连续字符
        if self._has_consecutive_chars(password, 3):
            return False, "密码包含过多连续字符（如123、abc等）"
        
        # 检查重复字符
        if self._has_repeated_chars(password, 3):
            return False, "密码包含过多重复字符"
        
        return True, ""
    
    def _has_consecutive_chars(self, password: str, min_length: int) -> bool:
        """检查是否有连续字符
        
        Args:
            password: 密码
            min_length: 最小连续长度
            
        Returns:
            bool: 是否有连续字符
        """
        # 检查数字连续
        for i in range(len(password) - min_length + 1):
            substring = password[i:i + min_length]
            
            # 检查数字连续（递增或递减）
            if substring.isdigit():
                nums = [int(c) for c in substring]
                # 递增
                if all(nums[j] + 1 == nums[j + 1] for j in range(len(nums) - 1)):
                    return True
                # 递减
                if all(nums[j] - 1 == nums[j + 1] for j in range(len(nums) - 1)):
                    return True
            
            # 检查字母连续
            if substring.isalpha():
                # 递增
                if all(ord(substring[j]) + 1 == ord(substring[j + 1]) 
                       for j in range(len(substring) - 1)):
                    return True
                # 递减
                if all(ord(substring[j]) - 1 == ord(substring[j + 1]) 
                       for j in range(len(substring) - 1)):
                    return True
        
        return False
    
    def _has_repeated_chars(self, password: str, min_repeat: int) -> bool:
        """检查是否有重复字符
        
        Args:
            password: 密码
            min_repeat: 最小重复次数
            
        Returns:
            bool: 是否有重复字符
        """
        count = 1
        for i in range(1, len(password)):
            if password[i] == password[i - 1]:
                count += 1
                if count >= min_repeat:
                    return True
            else:
                count = 1
        return False
    
    def generate_secure_password(self, length: int = 16) -> str:
        """生成安全密码
        
        Args:
            length: 密码长度
            
        Returns:
            str: 生成的密码
        """
        if length < self.PASSWORD_MIN_LENGTH:
            length = self.PASSWORD_MIN_LENGTH
        
        # 确保包含所有必要的字符类型
        alphabet = string.ascii_letters + string.digits + self.SPECIAL_CHARS
        
        while True:
            # 生成密码
            password = ''.join(secrets.choice(alphabet) for _ in range(length))
            
            # 确保包含至少一个小写字母
            if not re.search(r'[a-z]', password):
                password = password[:-1] + secrets.choice(string.ascii_lowercase)
            
            # 确保包含至少一个大写字母
            if not re.search(r'[A-Z]', password):
                password = password[:-1] + secrets.choice(string.ascii_uppercase)
            
            # 确保包含至少一个数字
            if not re.search(r'\d', password):
                password = password[:-1] + secrets.choice(string.digits)
            
            # 确保包含至少一个特殊字符
            if not re.search(r'[' + re.escape(self.SPECIAL_CHARS) + ']', password):
                password = password[:-1] + secrets.choice(self.SPECIAL_CHARS)
            
            # 打乱顺序
            password_list = list(password)
            secrets.SystemRandom().shuffle(password_list)
            password = ''.join(password_list)
            
            # 验证强度
            is_valid, _ = self.validate_password_strength(password)
            if is_valid:
                return password


class JWTManager:
    """JWT令牌管理器"""
    
    # 令牌类型
    TOKEN_TYPE_ACCESS = 'access'
    TOKEN_TYPE_REFRESH = 'refresh'
    
    # 默认过期时间（小时）
    DEFAULT_ACCESS_EXPIRY = 1  # 访问令牌1小时
    DEFAULT_REFRESH_EXPIRY = 24 * 7  # 刷新令牌7天
    
    def __init__(self, secret_key: Optional[str] = None, 
                 access_expiry_hours: Optional[int] = None,
                 refresh_expiry_hours: Optional[int] = None):
        """初始化JWT管理器
        
        Args:
            secret_key: 密钥，如果为None则自动生成
            access_expiry_hours: 访问令牌过期时间（小时）
            refresh_expiry_hours: 刷新令牌过期时间（小时）
        """
        if not JWT_AVAILABLE:
            raise ImportError("需要安装 PyJWT 库: pip install pyjwt")
        
        # 生成或使用密钥
        if secret_key:
            self.secret_key = secret_key
        else:
            # 生成安全的随机密钥
            self.secret_key = secrets.token_urlsafe(64)
        
        # 过期时间
        self.access_expiry_hours = access_expiry_hours or self.DEFAULT_ACCESS_EXPIRY
        self.refresh_expiry_hours = refresh_expiry_hours or self.DEFAULT_REFRESH_EXPIRY
        
        # 算法
        self.algorithm = 'HS256'
        
        # 已撤销的令牌（简单的内存黑名单，生产环境建议使用Redis）
        self.revoked_tokens: Dict[str, datetime] = {}
    
    def _cleanup_revoked_tokens(self):
        """清理已过期的撤销令牌"""
        now = datetime.now(timezone.utc)
        expired_keys = [
            jti for jti, exp in self.revoked_tokens.items() 
            if exp < now
        ]
        for jti in expired_keys:
            del self.revoked_tokens[jti]
    
    def _generate_jti(self) -> str:
        """生成唯一的令牌ID
        
        Returns:
            str: 令牌ID
        """
        return secrets.token_urlsafe(32)
    
    def create_access_token(self, user_id: int, username: str, role: str,
                            additional_claims: Optional[Dict[str, Any]] = None) -> Tuple[str, str]:
        """创建访问令牌
        
        Args:
            user_id: 用户ID
            username: 用户名
            role: 角色
            additional_claims: 额外的声明
            
        Returns:
            tuple: (令牌, 令牌ID)
        """
        jti = self._generate_jti()
        now = datetime.now(timezone.utc)
        
        claims = {
            'user_id': user_id,
            'username': username,
            'role': role,
            'type': self.TOKEN_TYPE_ACCESS,
            'jti': jti,
            'iat': now,
            'exp': now + timedelta(hours=self.access_expiry_hours),
            'nbf': now
        }
        
        if additional_claims:
            claims.update(additional_claims)
        
        token = jwt.encode(claims, self.secret_key, algorithm=self.algorithm)
        
        return token, jti
    
    def create_refresh_token(self, user_id: int, username: str,
                             additional_claims: Optional[Dict[str, Any]] = None) -> Tuple[str, str]:
        """创建刷新令牌
        
        Args:
            user_id: 用户ID
            username: 用户名
            additional_claims: 额外的声明
            
        Returns:
            tuple: (令牌, 令牌ID)
        """
        jti = self._generate_jti()
        now = datetime.now(timezone.utc)
        
        claims = {
            'user_id': user_id,
            'username': username,
            'type': self.TOKEN_TYPE_REFRESH,
            'jti': jti,
            'iat': now,
            'exp': now + timedelta(hours=self.refresh_expiry_hours),
            'nbf': now
        }
        
        if additional_claims:
            claims.update(additional_claims)
        
        token = jwt.encode(claims, self.secret_key, algorithm=self.algorithm)
        
        return token, jti
    
    def create_token_pair(self, user_id: int, username: str, role: str,
                          additional_claims: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        """创建令牌对（访问令牌 + 刷新令牌）
        
        Args:
            user_id: 用户ID
            username: 用户名
            role: 角色
            additional_claims: 额外的声明
            
        Returns:
            dict: 包含访问令牌和刷新令牌的字典
        """
        access_token, access_jti = self.create_access_token(
            user_id, username, role, additional_claims
        )
        
        refresh_token, refresh_jti = self.create_refresh_token(
            user_id, username, additional_claims
        )
        
        return {
            'access_token': access_token,
            'refresh_token': refresh_token,
            'access_jti': access_jti,
            'refresh_jti': refresh_jti,
            'access_expires_in': self.access_expiry_hours * 3600,
            'refresh_expires_in': self.refresh_expiry_hours * 3600,
            'token_type': 'Bearer'
        }
    
    def decode_token(self, token: str, verify_exp: bool = True) -> Tuple[Optional[Dict[str, Any]], Optional[str]]:
        """解码并验证令牌
        
        Args:
            token: JWT令牌
            verify_exp: 是否验证过期时间
            
        Returns:
            tuple: (载荷, 错误信息)
        """
        try:
            options = {}
            if not verify_exp:
                options['verify_exp'] = False
            
            payload = jwt.decode(
                token,
                self.secret_key,
                algorithms=[self.algorithm],
                options=options
            )
            
            # 检查是否被撤销
            jti = payload.get('jti')
            if jti and jti in self.revoked_tokens:
                self._cleanup_revoked_tokens()
                if jti in self.revoked_tokens:
                    return None, "令牌已被撤销"
            
            return payload, None
            
        except jwt.ExpiredSignatureError:
            return None, "令牌已过期"
        except jwt.InvalidTokenError as e:
            return None, f"无效的令牌: {str(e)}"
        except Exception as e:
            return None, f"令牌验证失败: {str(e)}"
    
    def refresh_access_token(self, refresh_token: str, 
                             user_role: str = 'user') -> Tuple[Optional[str], Optional[str]]:
        """使用刷新令牌获取新的访问令牌
        
        Args:
            refresh_token: 刷新令牌
            user_role: 用户角色（用于生成新令牌）
            
        Returns:
            tuple: (新的访问令牌, 错误信息)
        """
        # 验证刷新令牌
        payload, error = self.decode_token(refresh_token)
        
        if error:
            return None, error
        
        # 验证令牌类型
        token_type = payload.get('type')
        if token_type != self.TOKEN_TYPE_REFRESH:
            return None, "需要刷新令牌"
        
        # 获取用户信息
        user_id = payload.get('user_id')
        username = payload.get('username')
        
        if not user_id or not username:
            return None, "令牌缺少必要信息"
        
        # 撤销原刷新令牌（可选，根据安全策略）
        jti = payload.get('jti')
        if jti:
            exp = payload.get('exp')
            if exp:
                self.revoked_tokens[jti] = datetime.fromtimestamp(exp, timezone.utc)
        
        # 创建新的访问令牌
        new_access_token, _ = self.create_access_token(user_id, username, user_role)
        
        return new_access_token, None
    
    def revoke_token(self, token: str) -> bool:
        """撤销令牌
        
        Args:
            token: 要撤销的令牌
            
        Returns:
            bool: 是否成功撤销
        """
        # 解码令牌获取信息
        payload, _ = self.decode_token(token, verify_exp=False)
        
        if payload:
            jti = payload.get('jti')
            exp = payload.get('exp')
            
            if jti:
                # 存储撤销时间
                if exp:
                    self.revoked_tokens[jti] = datetime.fromtimestamp(exp, timezone.utc)
                else:
                    self.revoked_tokens[jti] = datetime.now(timezone.utc) + timedelta(hours=1)
                
                return True
        
        return False
    
    def is_token_valid(self, token: str, token_type: Optional[str] = None) -> Tuple[bool, Optional[str]]:
        """检查令牌是否有效
        
        Args:
            token: JWT令牌
            token_type: 令牌类型（access或refresh），为None则不检查类型
            
        Returns:
            tuple: (是否有效, 错误信息)
        """
        payload, error = self.decode_token(token)
        
        if error:
            return False, error
        
        if token_type:
            actual_type = payload.get('type')
            if actual_type != token_type:
                return False, f"令牌类型错误，需要{token_type}类型"
        
        return True, None
    
    def get_token_info(self, token: str) -> Optional[Dict[str, Any]]:
        """获取令牌信息（不验证过期）
        
        Args:
            token: JWT令牌
            
        Returns:
            dict: 令牌信息
        """
        payload, _ = self.decode_token(token, verify_exp=False)
        return payload


class ParameterValidator:
    """参数校验器"""
    
    # 常用正则表达式
    PATTERNS = {
        'username': r'^[a-zA-Z0-9_]{3,32}$',
        'email': r'^[a-zA-Z0-9_.+-]+@[a-zA-Z0-9-]+\.[a-zA-Z0-9-.]+$',
        'phone': r'^1[3-9]\d{9}$',  # 中国手机号
        'ip': r'^(\d{1,3}\.){3}\d{1,3}$',
        'url': r'^https?://[^\s/$.?#].[^\s]*$',
        'uuid': r'^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$',
    }
    
    @staticmethod
    def validate_string(value: Any, min_length: int = 0, max_length: int = 1000,
                        allow_empty: bool = False, pattern: Optional[str] = None) -> Tuple[bool, str]:
        """验证字符串参数
        
        Args:
            value: 待验证的值
            min_length: 最小长度
            max_length: 最大长度
            allow_empty: 是否允许为空
            pattern: 正则表达式模式
            
        Returns:
            tuple: (是否有效, 错误信息)
        """
        if value is None:
            if allow_empty:
                return True, ""
            return False, "参数不能为空"
        
        if not isinstance(value, str):
            return False, "参数必须是字符串类型"
        
        if not value.strip() and not allow_empty:
            return False, "参数不能为空"
        
        value = value.strip()
        
        if len(value) < min_length:
            return False, f"参数长度不能少于 {min_length} 个字符"
        
        if len(value) > max_length:
            return False, f"参数长度不能超过 {max_length} 个字符"
        
        if pattern:
            if not re.match(pattern, value):
                return False, "参数格式不正确"
        
        return True, ""
    
    @staticmethod
    def validate_integer(value: Any, min_value: Optional[int] = None,
                         max_value: Optional[int] = None,
                         allow_none: bool = False) -> Tuple[bool, str, Optional[int]]:
        """验证整数参数
        
        Args:
            value: 待验证的值
            min_value: 最小值
            max_value: 最大值
            allow_none: 是否允许为None
            
        Returns:
            tuple: (是否有效, 错误信息, 转换后的整数值)
        """
        if value is None:
            if allow_none:
                return True, "", None
            return False, "参数不能为空", None
        
        # 尝试转换为整数
        try:
            if isinstance(value, str):
                value = value.strip()
                if not value:
                    if allow_none:
                        return True, "", None
                    return False, "参数不能为空", None
                int_value = int(value)
            else:
                int_value = int(value)
        except (ValueError, TypeError):
            return False, "参数必须是整数类型", None
        
        if min_value is not None and int_value < min_value:
            return False, f"参数不能小于 {min_value}", None
        
        if max_value is not None and int_value > max_value:
            return False, f"参数不能大于 {max_value}", None
        
        return True, "", int_value
    
    @staticmethod
    def validate_boolean(value: Any, allow_none: bool = False) -> Tuple[bool, str, Optional[bool]]:
        """验证布尔参数
        
        Args:
            value: 待验证的值
            allow_none: 是否允许为None
            
        Returns:
            tuple: (是否有效, 错误信息, 转换后的布尔值)
        """
        if value is None:
            if allow_none:
                return True, "", None
            return False, "参数不能为空", None
        
        # 字符串形式的布尔值
        if isinstance(value, str):
            value_lower = value.lower().strip()
            if value_lower in ('true', '1', 'yes', 'on'):
                return True, "", True
            elif value_lower in ('false', '0', 'no', 'off'):
                return True, "", False
            else:
                return False, "参数必须是布尔值", None
        
        # 直接是布尔值
        if isinstance(value, bool):
            return True, "", value
        
        # 数字形式
        if isinstance(value, (int, float)):
            return True, "", bool(value)
        
        return False, "参数必须是布尔值", None
    
    @staticmethod
    def validate_enum(value: Any, allowed_values: list,
                      allow_none: bool = False) -> Tuple[bool, str, Any]:
        """验证枚举参数
        
        Args:
            value: 待验证的值
            allowed_values: 允许的值列表
            allow_none: 是否允许为None
            
        Returns:
            tuple: (是否有效, 错误信息, 值)
        """
        if value is None:
            if allow_none:
                return True, "", None
            return False, "参数不能为空", None
        
        if value not in allowed_values:
            allowed_str = ', '.join(str(v) for v in allowed_values)
            return False, f"参数值必须是以下之一: {allowed_str}", None
        
        return True, "", value
    
    @staticmethod
    def validate_username(value: Any, allow_empty: bool = False) -> Tuple[bool, str]:
        """验证用户名
        
        Args:
            value: 用户名
            allow_empty: 是否允许为空
            
        Returns:
            tuple: (是否有效, 错误信息)
        """
        return ParameterValidator.validate_string(
            value,
            min_length=3,
            max_length=32,
            allow_empty=allow_empty,
            pattern=ParameterValidator.PATTERNS['username']
        )
    
    @staticmethod
    def validate_email(value: Any, allow_empty: bool = False) -> Tuple[bool, str]:
        """验证邮箱
        
        Args:
            value: 邮箱地址
            allow_empty: 是否允许为空
            
        Returns:
            tuple: (是否有效, 错误信息)
        """
        if value is None or (isinstance(value, str) and not value.strip()):
            if allow_empty:
                return True, ""
            return False, "邮箱不能为空"
        
        return ParameterValidator.validate_string(
            value,
            min_length=5,
            max_length=255,
            allow_empty=allow_empty,
            pattern=ParameterValidator.PATTERNS['email']
        )
    
    @staticmethod
    def validate_phone(value: Any, allow_empty: bool = False) -> Tuple[bool, str]:
        """验证手机号
        
        Args:
            value: 手机号
            allow_empty: 是否允许为空
            
        Returns:
            tuple: (是否有效, 错误信息)
        """
        if value is None or (isinstance(value, str) and not value.strip()):
            if allow_empty:
                return True, ""
            return False, "手机号不能为空"
        
        return ParameterValidator.validate_string(
            value,
            min_length=11,
            max_length=11,
            allow_empty=allow_empty,
            pattern=ParameterValidator.PATTERNS['phone']
        )


class RateLimiter:
    """请求频率限制器"""
    
    def __init__(self, max_requests: int = 100, window_seconds: int = 60):
        """初始化频率限制器
        
        Args:
            max_requests: 时间窗口内最大请求数
            window_seconds: 时间窗口（秒）
        """
        self.max_requests = max_requests
        self.window_seconds = window_seconds
        
        # 存储请求记录: {identifier: [(timestamp, count), ...]}
        self.request_history: Dict[str, list] = {}
        self._lock = threading.Lock()
    
    def _cleanup_old_requests(self, identifier: str, now: float):
        """清理过期的请求记录
        
        Args:
            identifier: 标识符
            now: 当前时间戳
        """
        if identifier not in self.request_history:
            return
        
        cutoff = now - self.window_seconds
        self.request_history[identifier] = [
            (ts, count) for ts, count in self.request_history[identifier]
            if ts > cutoff
        ]
        
        # 如果没有记录了，删除键
        if not self.request_history[identifier]:
            del self.request_history[identifier]
    
    def check_and_increment(self, identifier: str, 
                            increment: int = 1) -> Tuple[bool, int, int]:
        """检查并增加请求计数
        
        Args:
            identifier: 标识符（如IP地址、用户ID）
            increment: 增加的数量
            
        Returns:
            tuple: (是否允许, 当前计数, 剩余请求数)
        """
        import threading
        
        with self._lock:
            now = datetime.now().timestamp()
            
            # 清理过期记录
            self._cleanup_old_requests(identifier, now)
            
            # 计算当前窗口内的总请求数
            current_count = sum(
                count for ts, count in self.request_history.get(identifier, [])
            )
            
            # 检查是否超过限制
            if current_count >= self.max_requests:
                return False, current_count, 0
            
            # 增加计数
            if identifier not in self.request_history:
                self.request_history[identifier] = []
            
            self.request_history[identifier].append((now, increment))
            
            new_count = current_count + increment
            remaining = max(0, self.max_requests - new_count)
            
            return True, new_count, remaining
    
    def get_remaining(self, identifier: str) -> int:
        """获取剩余请求数
        
        Args:
            identifier: 标识符
            
        Returns:
            int: 剩余请求数
        """
        import threading
        
        with self._lock:
            now = datetime.now().timestamp()
            self._cleanup_old_requests(identifier, now)
            
            current_count = sum(
                count for ts, count in self.request_history.get(identifier, [])
            )
            
            return max(0, self.max_requests - current_count)
    
    def reset(self, identifier: str):
        """重置标识符的计数
        
        Args:
            identifier: 标识符
        """
        import threading
        
        with self._lock:
            if identifier in self.request_history:
                del self.request_history[identifier]


class PathSecurity:
    """路径安全工具"""
    
    @staticmethod
    def safe_join(base_dir: str, *paths) -> Tuple[bool, str]:
        """安全拼接路径，防止目录遍历
        
        Args:
            base_dir: 基础目录
            *paths: 要拼接的路径部分
            
        Returns:
            tuple: (是否安全, 完整路径或错误信息)
        """
        try:
            # 标准化基础路径
            base_dir = os.path.abspath(base_dir)
            
            # 拼接路径
            full_path = os.path.abspath(os.path.join(base_dir, *paths))
            
            # 检查最终路径是否在基础目录内
            if not full_path.startswith(base_dir + os.sep) and full_path != base_dir:
                return False, "路径访问被拒绝（目录遍历攻击）"
            
            # 额外检查：不允许包含 ..
            for path_part in paths:
                if '..' in str(path_part):
                    return False, "路径包含非法字符"
            
            return True, full_path
            
        except Exception as e:
            return False, f"路径处理错误: {str(e)}"
    
    @staticmethod
    def is_safe_filename(filename: str) -> Tuple[bool, str]:
        """检查文件名是否安全
        
        Args:
            filename: 文件名
            
        Returns:
            tuple: (是否安全, 错误信息)
        """
        if not filename or not isinstance(filename, str):
            return False, "文件名不能为空"
        
        # 检查目录遍历字符
        dangerous_patterns = [
            '..',
            '/',
            '\\',
            ':',
            '*',
            '?',
            '"',
            '<',
            '>',
            '|',
            '\x00',  # 空字符
        ]
        
        for pattern in dangerous_patterns:
            if pattern in filename:
                return False, f"文件名包含非法字符: {pattern}"
        
        # 检查文件扩展名
        allowed_extensions = {
            # 图片
            '.jpg', '.jpeg', '.png', '.gif', '.bmp', '.webp',
            # 视频
            '.mp4', '.avi', '.mov', '.mkv',
            # 文档
            '.pdf', '.txt', '.log',
            # 数据
            '.json', '.csv', '.yaml', '.yml'
        }
        
        # 获取扩展名（小写）
        _, ext = os.path.splitext(filename.lower())
        
        if ext and ext not in allowed_extensions:
            return False, f"不允许的文件类型: {ext}"
        
        # 检查文件名长度
        if len(filename) > 255:
            return False, "文件名过长"
        
        return True, ""
    
    @staticmethod
    def sanitize_filename(filename: str) -> str:
        """清理文件名，移除危险字符
        
        Args:
            filename: 原始文件名
            
        Returns:
            str: 清理后的文件名
        """
        if not filename:
            return ""
        
        # 替换危险字符
        dangerous_chars = ['/', '\\', ':', '*', '?', '"', '<', '>', '|', '\x00', '..']
        
        sanitized = filename
        for char in dangerous_chars:
            sanitized = sanitized.replace(char, '_')
        
        # 限制长度
        if len(sanitized) > 255:
            name, ext = os.path.splitext(sanitized)
            sanitized = name[:255 - len(ext)] + ext
        
        return sanitized


class DateTimeUtil:
    """日期时间工具（统一使用UTC）"""
    
    @staticmethod
    def now_utc() -> datetime:
        """获取当前UTC时间
        
        Returns:
            datetime: 带时区信息的UTC时间
        """
        return datetime.now(timezone.utc)
    
    @staticmethod
    def now_iso() -> str:
        """获取当前UTC时间的ISO格式字符串
        
        Returns:
            str: ISO格式的时间字符串
        """
        return DateTimeUtil.now_utc().isoformat()
    
    @staticmethod
    def to_utc(dt: datetime) -> datetime:
        """将本地时间转换为UTC时间
        
        Args:
            dt: 待转换的时间
            
        Returns:
            datetime: UTC时间
        """
        if dt.tzinfo is None:
            # 假设是本地时间，转换为UTC
            return dt.astimezone(timezone.utc)
        else:
            # 已经有时区信息，转换为UTC
            return dt.astimezone(timezone.utc)
    
    @staticmethod
    def from_iso(iso_string: str) -> datetime:
        """从ISO格式字符串解析时间
        
        Args:
            iso_string: ISO格式的时间字符串
            
        Returns:
            datetime: 带时区信息的时间
        """
        try:
            # 尝试解析带时区的格式
            dt = datetime.fromisoformat(iso_string)
            if dt.tzinfo is None:
                # 如果没有时区信息，假设是UTC
                dt = dt.replace(tzinfo=timezone.utc)
            return dt
        except ValueError:
            # 尝试其他格式
            raise ValueError(f"无法解析时间字符串: {iso_string}")
    
    @staticmethod
    def format_iso(dt: datetime) -> str:
        """格式化时间为ISO字符串
        
        Args:
            dt: 时间
            
        Returns:
            str: ISO格式字符串
        """
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.isoformat()
    
    @staticmethod
    def get_timestamp(dt: Optional[datetime] = None) -> float:
        """获取时间戳（秒）
        
        Args:
            dt: 时间，默认为当前UTC时间
            
        Returns:
            float: Unix时间戳
        """
        if dt is None:
            dt = DateTimeUtil.now_utc()
        
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        
        return dt.timestamp()


# 单例实例
_password_security = None
_jwt_manager = None


def get_password_security() -> PasswordSecurity:
    """获取密码安全处理器单例"""
    global _password_security
    if _password_security is None:
        _password_security = PasswordSecurity()
    return _password_security


def get_jwt_manager(secret_key: Optional[str] = None) -> JWTManager:
    """获取JWT管理器单例
    
    Args:
        secret_key: 密钥（首次调用时使用）
    """
    global _jwt_manager
    if _jwt_manager is None:
        if secret_key is None:
            # 生成安全密钥
            secret_key = secrets.token_urlsafe(64)
        _jwt_manager = JWTManager(secret_key=secret_key)
    return _jwt_manager
