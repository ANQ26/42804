#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
后台管理系统
使用Flask提供Web API服务
"""

import os
import sys
import json
import hashlib
from datetime import datetime, timedelta
from functools import wraps

from flask import Flask, request, jsonify, send_from_directory
from flask_cors import CORS
import jwt

# 添加项目根目录到路径
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from utils.config import load_config
from services.storage_service import StorageService


class AdminServer:
    """后台管理服务器类"""
    
    def __init__(self, config_path='config.yaml'):
        """初始化管理服务器
        
        Args:
            config_path: 配置文件路径
        """
        self.config = load_config(config_path)
        
        # 获取配置
        self.admin_config = self.config.get('admin', {})
        self.storage_config = self.config.get('storage', {})
        
        self.host = self.admin_config.get('host', '0.0.0.0')
        self.port = self.admin_config.get('port', 5000)
        self.secret_key = self.admin_config.get('secret_key', 'driver_monitor_secret_key')
        self.token_expiry = self.admin_config.get('token_expiry', 24)
        
        # 初始化存储服务
        self.storage_service = StorageService(self.storage_config)
        
        # 创建Flask应用
        self.app = Flask(__name__)
        self.app.config['SECRET_KEY'] = self.secret_key
        
        # 启用CORS
        CORS(self.app, supports_credentials=True)
        
        # 注册路由
        self._register_routes()
        
        # 记录日志
        self.storage_service.log_event(
            log_level='INFO',
            module='AdminServer',
            message='后台管理系统初始化完成'
        )
    
    def _token_required(self, f):
        """JWT Token验证装饰器"""
        @wraps(f)
        def decorated(*args, **kwargs):
            token = None
            
            # 从请求头获取Token
            if 'Authorization' in request.headers:
                auth_header = request.headers['Authorization']
                if auth_header.startswith('Bearer '):
                    token = auth_header.split(' ')[1]
            
            if not token:
                return jsonify({
                    'success': False,
                    'message': '缺少认证Token'
                }), 401
            
            try:
                # 验证Token
                data = jwt.decode(token, self.secret_key, algorithms=['HS256'])
                current_user = self.storage_service.get_user_by_id(data['user_id'])
                
                if not current_user:
                    return jsonify({
                        'success': False,
                        'message': '用户不存在'
                    }), 401
                
            except jwt.ExpiredSignatureError:
                return jsonify({
                    'success': False,
                    'message': 'Token已过期'
                }), 401
            except jwt.InvalidTokenError:
                return jsonify({
                    'success': False,
                    'message': '无效的Token'
                }), 401
            
            return f(current_user, *args, **kwargs)
        
        return decorated
    
    def _admin_required(self, f):
        """管理员权限验证装饰器"""
        @wraps(f)
        def decorated(current_user, *args, **kwargs):
            if current_user.get('role') != 'admin':
                return jsonify({
                    'success': False,
                    'message': '需要管理员权限'
                }), 403
            return f(current_user, *args, **kwargs)
        return decorated
    
    def _register_routes(self):
        """注册API路由"""
        
        # ==================== 认证相关 ====================
        
        @self.app.route('/api/auth/login', methods=['POST'])
        def login():
            """用户登录"""
            try:
                data = request.get_json()
                username = data.get('username', '')
                password = data.get('password', '')
                
                if not username or not password:
                    return jsonify({
                        'success': False,
                        'message': '用户名和密码不能为空'
                    }), 400
                
                # 验证用户
                user = self.storage_service.verify_user(username, password)
                
                if not user:
                    return jsonify({
                        'success': False,
                        'message': '用户名或密码错误'
                    }), 401
                
                # 生成JWT Token
                token = jwt.encode({
                    'user_id': user['id'],
                    'username': user['username'],
                    'role': user['role'],
                    'exp': datetime.utcnow() + timedelta(hours=self.token_expiry)
                }, self.secret_key, algorithm='HS256')
                
                # 记录登录日志
                self.storage_service.log_event(
                    log_level='INFO',
                    module='Auth',
                    message=f'用户登录: {username}',
                    user_id=user['id'],
                    ip_address=request.remote_addr
                )
                
                return jsonify({
                    'success': True,
                    'message': '登录成功',
                    'data': {
                        'token': token,
                        'user': {
                            'id': user['id'],
                            'username': user['username'],
                            'role': user['role'],
                            'email': user.get('email'),
                            'phone': user.get('phone')
                        }
                    }
                })
                
            except Exception as e:
                return jsonify({
                    'success': False,
                    'message': f'登录失败: {str(e)}'
                }), 500
        
        @self.app.route('/api/auth/change-password', methods=['POST'])
        @self._token_required
        def change_password(current_user):
            """修改密码"""
            try:
                data = request.get_json()
                old_password = data.get('old_password', '')
                new_password = data.get('new_password', '')
                
                if not old_password or not new_password:
                    return jsonify({
                        'success': False,
                        'message': '旧密码和新密码不能为空'
                    }), 400
                
                # 验证旧密码
                user = self.storage_service.verify_user(
                    current_user['username'], 
                    old_password
                )
                
                if not user:
                    return jsonify({
                        'success': False,
                        'message': '旧密码错误'
                    }), 400
                
                # 更新密码
                self.storage_service.update_user(current_user['id'], {
                    'password': new_password
                })
                
                # 记录日志
                self.storage_service.log_event(
                    log_level='INFO',
                    module='Auth',
                    message='用户修改密码',
                    user_id=current_user['id']
                )
                
                return jsonify({
                    'success': True,
                    'message': '密码修改成功'
                })
                
            except Exception as e:
                return jsonify({
                    'success': False,
                    'message': f'修改密码失败: {str(e)}'
                }), 500
        
        # ==================== 用户管理 ====================
        
        @self.app.route('/api/users', methods=['GET'])
        @self._token_required
        @self._admin_required
        def get_users(current_user):
            """获取用户列表"""
            try:
                page = int(request.args.get('page', 1))
                limit = int(request.args.get('limit', 20))
                offset = (page - 1) * limit
                
                users = self.storage_service.get_all_users(limit=limit, offset=offset)
                
                return jsonify({
                    'success': True,
                    'data': {
                        'users': users,
                        'page': page,
                        'limit': limit
                    }
                })
                
            except Exception as e:
                return jsonify({
                    'success': False,
                    'message': f'获取用户列表失败: {str(e)}'
                }), 500
        
        @self.app.route('/api/users', methods=['POST'])
        @self._token_required
        @self._admin_required
        def create_user(current_user):
            """创建用户"""
            try:
                data = request.get_json()
                
                username = data.get('username', '').strip()
                password = data.get('password', '')
                role = data.get('role', 'user')
                email = data.get('email', '').strip() or None
                phone = data.get('phone', '').strip() or None
                
                if not username or not password:
                    return jsonify({
                        'success': False,
                        'message': '用户名和密码不能为空'
                    }), 400
                
                if role not in ['user', 'admin']:
                    return jsonify({
                        'success': False,
                        'message': '无效的角色'
                    }), 400
                
                user_id = self.storage_service.create_user(
                    username=username,
                    password=password,
                    role=role,
                    email=email,
                    phone=phone
                )
                
                # 记录日志
                self.storage_service.log_event(
                    log_level='INFO',
                    module='UserManagement',
                    message=f'创建用户: {username}',
                    user_id=current_user['id'],
                    details={'new_user_id': user_id}
                )
                
                return jsonify({
                    'success': True,
                    'message': '用户创建成功',
                    'data': {'user_id': user_id}
                })
                
            except ValueError as e:
                return jsonify({
                    'success': False,
                    'message': str(e)
                }), 400
            except Exception as e:
                return jsonify({
                    'success': False,
                    'message': f'创建用户失败: {str(e)}'
                }), 500
        
        @self.app.route('/api/users/<int:user_id>', methods=['PUT'])
        @self._token_required
        @self._admin_required
        def update_user(current_user, user_id):
            """更新用户信息"""
            try:
                data = request.get_json()
                
                updates = {}
                if 'email' in data:
                    updates['email'] = data['email'].strip() or None
                if 'phone' in data:
                    updates['phone'] = data['phone'].strip() or None
                if 'role' in data:
                    if data['role'] in ['user', 'admin']:
                        updates['role'] = data['role']
                if 'is_active' in data:
                    updates['is_active'] = 1 if data['is_active'] else 0
                if 'password' in data and data['password']:
                    updates['password'] = data['password']
                
                if not updates:
                    return jsonify({
                        'success': False,
                        'message': '没有要更新的字段'
                    }), 400
                
                success = self.storage_service.update_user(user_id, updates)
                
                if not success:
                    return jsonify({
                        'success': False,
                        'message': '用户不存在'
                    }), 404
                
                # 记录日志
                self.storage_service.log_event(
                    log_level='INFO',
                    module='UserManagement',
                    message=f'更新用户信息: ID={user_id}',
                    user_id=current_user['id'],
                    details={'updates': list(updates.keys())}
                )
                
                return jsonify({
                    'success': True,
                    'message': '用户信息更新成功'
                })
                
            except Exception as e:
                return jsonify({
                    'success': False,
                    'message': f'更新用户失败: {str(e)}'
                }), 500
        
        # ==================== 告警管理 ====================
        
        @self.app.route('/api/alerts', methods=['GET'])
        @self._token_required
        def get_alerts(current_user):
            """获取告警列表"""
            try:
                # 获取查询参数
                page = int(request.args.get('page', 1))
                limit = int(request.args.get('limit', 20))
                offset = (page - 1) * limit
                
                alert_type = request.args.get('type')
                alert_level = request.args.get('level')
                is_read = request.args.get('is_read')
                is_handled = request.args.get('is_handled')
                
                # 转换布尔值
                if is_read is not None:
                    is_read = is_read.lower() in ['true', '1', 'yes']
                if is_handled is not None:
                    is_handled = is_handled.lower() in ['true', '1', 'yes']
                
                alerts = self.storage_service.get_alerts(
                    alert_type=alert_type,
                    alert_level=alert_level,
                    is_read=is_read,
                    is_handled=is_handled,
                    limit=limit,
                    offset=offset
                )
                
                return jsonify({
                    'success': True,
                    'data': {
                        'alerts': alerts,
                        'page': page,
                        'limit': limit
                    }
                })
                
            except Exception as e:
                return jsonify({
                    'success': False,
                    'message': f'获取告警列表失败: {str(e)}'
                }), 500
        
        @self.app.route('/api/alerts/<int:alert_id>', methods=['GET'])
        @self._token_required
        def get_alert_detail(current_user, alert_id):
            """获取告警详情"""
            try:
                alert = self.storage_service.get_alert_by_id(alert_id)
                
                if not alert:
                    return jsonify({
                        'success': False,
                        'message': '告警记录不存在'
                    }), 404
                
                # 标记为已读
                self.storage_service.update_alert(alert_id, {'is_read': 1})
                
                return jsonify({
                    'success': True,
                    'data': alert
                })
                
            except Exception as e:
                return jsonify({
                    'success': False,
                    'message': f'获取告警详情失败: {str(e)}'
                }), 500
        
        @self.app.route('/api/alerts/<int:alert_id>/handle', methods=['POST'])
        @self._token_required
        def handle_alert(current_user, alert_id):
            """处理告警"""
            try:
                data = request.get_json()
                notes = data.get('notes', '')
                
                updates = {
                    'is_handled': 1,
                    'handled_by': current_user['id']
                }
                
                if notes:
                    updates['notes'] = notes
                
                success = self.storage_service.update_alert(alert_id, updates)
                
                if not success:
                    return jsonify({
                        'success': False,
                        'message': '告警记录不存在'
                    }), 404
                
                # 记录日志
                self.storage_service.log_event(
                    log_level='INFO',
                    module='AlertManagement',
                    message=f'处理告警: ID={alert_id}',
                    user_id=current_user['id'],
                    details={'notes': notes}
                )
                
                return jsonify({
                    'success': True,
                    'message': '告警处理成功'
                })
                
            except Exception as e:
                return jsonify({
                    'success': False,
                    'message': f'处理告警失败: {str(e)}'
                }), 500
        
        # ==================== 统计数据 ====================
        
        @self.app.route('/api/statistics', methods=['GET'])
        @self._token_required
        def get_statistics(current_user):
            """获取统计数据"""
            try:
                # 获取时间范围参数
                days = request.args.get('days', 7)
                try:
                    days = int(days)
                except:
                    days = 7
                
                from datetime import timedelta
                end_time = datetime.now()
                start_time = end_time - timedelta(days=days)
                
                stats = self.storage_service.get_statistics(
                    start_time=start_time,
                    end_time=end_time
                )
                
                return jsonify({
                    'success': True,
                    'data': stats
                })
                
            except Exception as e:
                return jsonify({
                    'success': False,
                    'message': f'获取统计数据失败: {str(e)}'
                }), 500
        
        # ==================== 系统日志 ====================
        
        @self.app.route('/api/logs', methods=['GET'])
        @self._token_required
        @self._admin_required
        def get_logs(current_user):
            """获取系统日志"""
            try:
                page = int(request.args.get('page', 1))
                limit = int(request.args.get('limit', 20))
                offset = (page - 1) * limit
                
                log_level = request.args.get('level')
                module = request.args.get('module')
                
                logs = self.storage_service.get_logs(
                    log_level=log_level,
                    module=module,
                    limit=limit,
                    offset=offset
                )
                
                return jsonify({
                    'success': True,
                    'data': {
                        'logs': logs,
                        'page': page,
                        'limit': limit
                    }
                })
                
            except Exception as e:
                return jsonify({
                    'success': False,
                    'message': f'获取系统日志失败: {str(e)}'
                }), 500
        
        # ==================== 截图服务 ====================
        
        @self.app.route('/api/screenshots/<path:filename>', methods=['GET'])
        @self._token_required
        def get_screenshot(current_user, filename):
            """获取告警截图"""
            try:
                screenshots_path = self.storage_service.screenshots_path
                
                # 安全检查：防止目录遍历
                if '..' in filename or filename.startswith('/'):
                    return jsonify({
                        'success': False,
                        'message': '无效的文件路径'
                    }), 400
                
                return send_from_directory(screenshots_path, filename)
                
            except Exception as e:
                return jsonify({
                    'success': False,
                    'message': f'获取截图失败: {str(e)}'
                }), 500
        
        # ==================== 系统信息 ====================
        
        @self.app.route('/api/system/info', methods=['GET'])
        @self._token_required
        def get_system_info(current_user):
            """获取系统信息"""
            try:
                info = {
                    'system_name': self.config.get('system', {}).get('name', '危险驾驶行为检测系统'),
                    'version': self.config.get('system', {}).get('version', '1.0.0'),
                    'debug': self.config.get('system', {}).get('debug', False),
                    'database_type': self.storage_config.get('database', {}).get('type', 'sqlite'),
                    'retention_days': self.storage_config.get('retention_days', 30)
                }
                
                return jsonify({
                    'success': True,
                    'data': info
                })
                
            except Exception as e:
                return jsonify({
                    'success': False,
                    'message': f'获取系统信息失败: {str(e)}'
                }), 500
        
        # ==================== 健康检查 ====================
        
        @self.app.route('/health', methods=['GET'])
        def health_check():
            """健康检查接口"""
            return jsonify({
                'status': 'healthy',
                'timestamp': datetime.now().isoformat()
            })
        
        @self.app.route('/api/health', methods=['GET'])
        def api_health_check():
            """API健康检查"""
            return jsonify({
                'success': True,
                'message': '服务运行正常',
                'timestamp': datetime.now().isoformat()
            })
    
    def run(self, debug=False):
        """启动服务器
        
        Args:
            debug: 是否启用调试模式
        """
        self.storage_service.log_event(
            log_level='INFO',
            module='AdminServer',
            message=f'后台管理服务启动: http://{self.host}:{self.port}'
        )
        
        self.app.run(
            host=self.host,
            port=self.port,
            debug=debug,
            threaded=True
        )


def main():
    """主函数"""
    import argparse
    
    parser = argparse.ArgumentParser(description='危险驾驶行为检测系统 - 后台管理服务')
    parser.add_argument('--config', '-c', default='config.yaml',
                       help='配置文件路径')
    parser.add_argument('--port', '-p', type=int, default=None,
                       help='服务端口')
    parser.add_argument('--debug', '-d', action='store_true',
                       help='调试模式')
    
    args = parser.parse_args()
    
    try:
        server = AdminServer(args.config)
        
        # 如果指定了端口，覆盖配置
        if args.port:
            server.port = args.port
        
        server.run(debug=args.debug)
        
    except Exception as e:
        print(f"启动失败: {str(e)}")
        sys.exit(1)


if __name__ == '__main__':
    main()
