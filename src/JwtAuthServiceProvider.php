<?php

namespace RedJasmine\JwtAuth;

use Illuminate\Support\Facades\Auth;
use RedJasmine\JwtAuth\Auth\JwtGuard;
use RedJasmine\JwtAuth\Auth\JwtUserProvider;
use RedJasmine\JwtAuth\Commands\GenerateRsaKeysCommand;
use Tymon\JWTAuth\Providers\LaravelServiceProvider;

class JwtAuthServiceProvider extends LaravelServiceProvider
{

    /**
     * 注册 Lcobucci JWT Provider
     * 重写父类方法，确保使用格式化后的密钥
     */
    protected function registerLcobucciProvider(): void
    {
        $this->app->singleton('tymon.jwt.provider.jwt.lcobucci', function ($app) {
            // 从环境变量或配置中读取密钥（优先使用环境变量，避免配置缓存问题）
            $privateKey = $this->config('keys.private');
            $publicKey =  $this->config('keys.public');
            
            // 格式化密钥
            if ($privateKey) {
                $privateKey = $this->formatPemKey($privateKey, 'PRIVATE KEY');
            }
            
            if ($publicKey) {
                $publicKey = $this->formatPemKey($publicKey, 'PUBLIC KEY');
            }
            
            // 构建密钥数组
            $keys = [
                'private' => $privateKey,
                'public' => $publicKey,
                'passphrase' => $this->config('keys.passphrase'),
            ];
          
            
            return new \Tymon\JWTAuth\Providers\JWT\Lcobucci(
                $this->config('secret'),
                $this->config('algo'),
                $keys
            );
        });
    }

    /**
     * 启动服务
     */
    public function boot() : void
    {
        parent::boot();

        // 注册命令
        if ($this->app->runningInConsole()) {
            $this->commands([
                GenerateRsaKeysCommand::class,
            ]);
        }
    }


    /**
     * 格式化 PEM 密钥
     * 如果密钥是单行格式，则转换为标准 PEM 格式
     *
     * @param  string|null  $key  密钥内容
     * @param  string  $type  密钥类型（PRIVATE KEY 或 PUBLIC KEY）
     *
     * @return string|null 格式化后的密钥
     */
    protected function formatPemKey(?string $key, string $type): ?string
    {
        // 如果密钥为空，直接返回
        if (empty($key)) {
            return $key;
        }

        // 移除首尾的引号和空白字符
        $key = trim($key, " \t\n\r\0\x0B\"'");
        
        // 如果处理后为空，返回 null
        if (empty($key)) {
            return null;
        }
        
        // 处理转义的引号（从 .env 文件中读取时可能包含）
        $key = str_replace('\\"', '"', $key);
        
        // 如果已经是标准格式（包含换行符），直接返回
        if (strpos($key, "\n") !== false) {
            return $key;
        }

        // 移除所有空白字符，提取密钥内容
        $keyContent = preg_replace('/\s+/', '', $key);
        
        // 移除 BEGIN/END 标记（不区分大小写，支持 PRIVATE KEY 和 PUBLIC KEY）
        $keyContent = preg_replace('/-----BEGIN\s+(PRIVATE|PUBLIC)\s+KEY-----\s*/i', '', $keyContent);
        $keyContent = preg_replace('/\s*-----END\s+(PRIVATE|PUBLIC)\s+KEY-----/i', '', $keyContent);
        $keyContent = trim($keyContent);

        // 如果密钥内容为空，返回原始密钥
        if (empty($keyContent)) {
            return $key;
        }

        // 将密钥内容按 64 字符一行分割
        $formattedKey = chunk_split($keyContent, 64, "\n");
        $formattedKey = trim($formattedKey);

        // 添加 PEM 标记
        return "-----BEGIN {$type}-----\n{$formattedKey}\n-----END {$type}-----\n";
    }

    protected function extendAuthGuard() : void
    {

        $this->registerJwtDriver();
        $this->registerJwtUserProvider();
    }

    /**
     * 注册JWT认证驱动
     */
    protected function registerJwtDriver() : void
    {

        // 替换原有的注册
        $this->app['auth']->extend('jwt', function ($app, $name, array $config) {
            $guard = new JwtGuard(
                $app['tymon.jwt'],
                $app['auth']->createUserProvider($config['provider']),
                $app['request']
            );
            $app->refresh('request', $guard, 'setRequest');

            return $guard;
        });


    }

    /**
     * 注册JWT用户提供者
     */
    protected function registerJwtUserProvider() : void
    {
        // 注册服务提供者
        Auth::provider('jwt-user', function ($app, array $config) {
            $provider = new JwtUserProvider($app['hash']);

            // 设置模型配置
            if (isset($config['models'])) {
                $provider->setModels($config['models']);
            }

            return $provider;
        });
    }


}
